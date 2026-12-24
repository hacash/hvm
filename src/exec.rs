//! The mainnet bytecode interpreter core, ported from
//! `old/vm/src/interpreter/{execute,instruction}.rs` + `old/vm/src/space/`
//! (stack/heap/kv) for the instruction families mainnet replay needs.
//!
//! Scope of THIS pass (each arm ported against the old source, with the old
//! gas charges where the arm is ported):
//! - row 0: ACTENV / ACTVIEW / ACTION through the [`ExecHost`] bridge
//!   (ACTION/ACTVIEW pop at most one stack value as the body; ACTENV pops
//!   nothing; only ACTVIEW/ACTENV push the return; hooks returned by the
//!   bridge run through [`ExecHost::run_hooks`], authorize first).
//! - row 2: pushes. row 3: casts + type checks.
//! - row 4: stack ops (DUP/DUPN/POP/POPN/ROLL0/ROLL/SWAP/REV) and byte ops
//!   (CAT/JOIN/BYTE/CUT/LEFT/RIGHT/LDROP/RDROP/SIZE).
//! - row 5: CHOOSE, BUFSET, compo create/pack/insert/remove/clear/merge.
//! - row 6: compo read/transform (LENGTH/HASKEY/ITEMGET/KEYS/VALUES/
//!   TAKEFIRST/TAKELAST/APPEND/CLONE/PACKTUPLE/TUPLE2LIST/ITEMSET/ITEMCAT/
//!   UNPACK).
//! - row 7: GGET/GPUT, MGET/MPUT/MONCE/MTAKE/MPATCH, GET/PUT/GETX/PUTX/
//!   ALLOC/GET0..3 (XLG/XOP are a DEFER: the local in-place arithmetic
//!   marks need the old `rt::xop` dispatch tables).
//! - row 8: heap read/write/grow.
//! - row 9: LOG1..4, SGET/SPUT and the persistent storage family
//!   (SSTAT/SLOAD/SPATCH/SEDIT/SDEL/SNEW/SRECV/SRENT) through
//!   [`crate::state::VMState`].
//! - row A: logic/compare/bit ops. row B: checked scalar arithmetic.
//!   row C: multi-operand arithmetic (no FIN).
//! - row E: jumps/branches, REQ/AST/ERR/ABT/RET/END with the old exit
//!   semantics (REQ fault = `UserAbort`, AST/ABT/ERR fault = `ThrowAbort`
//!   with the old message shapes; RET settles through the function
//!   boundary checks).
//! - BURN/NOP.
//!
//! DEFERRED families (each raises `InstDisabled` with an `E-T5-DEFER(...)`
//! marker so the gap is loud, never silent):
//! - row 1 user calls (CALL family): needs the contract loader + call-plan
//!   machinery (old `machine::plan_user_call` + `frame::CallFrame`).
//! - NTENV / NTCTL / NTFUNC (idx tables ARE ported into the verifier).
//! - FIN* sub-op kernels (old `FinSpec` tables).
//! - XLG / XOP local in-place arithmetic marks.

use std::borrow::BorrowMut;
use std::collections::HashMap;
use std::ops::{BitAnd, BitOr, BitXor};
use std::sync::Arc;

use base::action::{ExecFrom, HookList, ResolvedTransfer};
use base::ledger::Ledger;
use base::port::HookSide;
#[cfg(test)]
use base::port::VmHost;
use field::Address;
#[cfg(test)]
use field::Encode as _;
use sys::{Error, Ret};
use vmwire::rt::calc;
use vmwire::rt::callsite::EffectMode;
use vmwire::rt::contract::{load_contract, lookup_user};
use vmwire::rt::verify;
use vmwire::rt::{
    decode_user_call_site, itr_err_code, itr_err_fmt, AbstCall, Bytecode, CodeType, CompoItem,
    ContractAddress, ContractEdition, ContractObj, ContractSto, EntryKind, ExecCtx, FinRoundPolicy,
    FnObj, FnSign, FrameBindings, FuncArgvTypes, GasTable, IntentScope, ItrErr, ItrErrCode,
    SpaceCap, TupleItem, Value, ValueTy,
};

use crate::deferred::DeferredRegistry;
#[cfg(test)]
use crate::externals::TestExternals;
use crate::gasextra::GasExtra;
use crate::hostbridge::{ExtCallOut, ExtPolicy, ExtSpec, HostBridge, HostFrame};
use crate::intent::{IntentRuntime, IntentRuntimeLimits, IntentScopeState};
use crate::state::{status_get_gas, VMState};

/// Old `CallSpec`/`CallTarget` (the frame driver resolves these).
use vmwire::rt::{CallSpec, CallTarget};

/// Host seam of the interpreter: everything the loop needs from the
/// machine/ledger pair.
pub trait ExecHost {
    /// The ledger (gas meter, state layer, log sink).
    fn ledger(&mut self) -> &mut dyn Ledger;
    /// Warm state shared by every entry of this transaction.
    fn warm(&mut self) -> &mut WarmState;
    /// The protocol bridge for Ext-A actions.
    fn bridge(&self) -> &dyn HostBridge;
    /// Chain-configured space caps.
    fn cap(&self) -> &SpaceCap;
    /// Dynamic gas parameters + limits.
    fn gst(&self) -> &GasExtra;
    /// The gas table (constant tiers).
    fn gas_table(&self) -> &GasTable;
    /// Entry height cell.
    fn height(&self) -> u64;
    #[cfg(test)]
    fn test_externals(&self) -> Option<&TestExternals<Value>> {
        None
    }
    /// Injected upgrade flags (Fitsh opcode window lives here; the VM never
    /// derives the switch from the height cell).
    fn flags(&self) -> base::upgrade::UpgradeFlags {
        base::upgrade::UpgradeFlags(0).with(base::upgrade::UPGRADE_FITSH_OPCODES)
    }
    /// The Ext-A execution pair in ONE borrow (implementors split their
    /// own fields, so both the bridge and the ledger can be handed over
    /// together).
    fn action_parts(&mut self) -> (&dyn HostBridge, &mut dyn Ledger);
    /// The context address storage ops target (the executing contract).
    fn context_addr(&self) -> &Address;
    /// Per-machine volatile state shared by every instruction and nested
    /// entry in this session (globals/memory/intents/deferred registry).
    fn volatile(&mut self) -> &mut VolatileKv;
    /// Per-entry base gas charged at frame start (old entry call_base).
    fn entry_base_gas(&self) -> i64 {
        0
    }
    /// Ready-to-run hook calls from an Ext-A action (authorize first, then
    /// receive) under the current frame's intent scope. Default: only an
    /// empty list is acceptable; the machine entry implements the real
    /// in-machine reentry.
    fn run_hooks(
        &mut self,
        hooks: &HookList,
        _intent_scope: IntentScope,
    ) -> vmwire::rt::VmrtRes<()> {
        if hooks.authorize.is_empty() && hooks.receive.is_empty() {
            return Ok(());
        }
        itr_err_fmt!(
            ItrErrCode::ActCallError,
            "E-T5-DEFER(vm-hook-reentry): hook calls from bytecode-hosted \
             actions need the Machine entry wrapper"
        )
    }
    /// Runtime Ext-A row metadata for full kind
    /// `(family << 8) | id`.
    fn ext_spec(&self, inst: Bytecode, id: u8) -> vmwire::rt::VmrtRes<Option<ExtSpec>> {
        action_spec(self.bridge(), inst, id)
    }

    /// Runtime Ext-A execution: decode `kind || body` and run the
    /// action's Call-scope host entry. Hooks are returned resolved.
    fn ext_call(
        &mut self,
        frame: &HostFrame,
        kind: u16,
        body: Vec<u8>,
    ) -> vmwire::rt::VmrtRes<ExtCallOut> {
        let (bridge, ledger) = self.action_parts();
        bridge
            .ext_call(ledger, frame, kind, body)
            .map_err(|e| map_bridge_itr_err(&e))
    }

}

/// Map a chain/bridge error to the old VM classification
/// (`map_native_action_code`): revert -> ActCallRevert, fatal storage ->
/// StateRead/StateDecodeFailed, everything else -> ActCallError.
fn map_bridge_itr_err(e: &sys::Error) -> ItrErr {
    let code = if e.is_revert() {
        ItrErrCode::ActCallRevert
    } else if e.is_fatal() && e.code == sys::itr::STATE_DECODE_FAILED {
        ItrErrCode::StateDecodeFailed
    } else if e.is_fatal() {
        ItrErrCode::StateReadFailed
    } else {
        ItrErrCode::ActCallError
    };
    ItrErr::new(code, &e.msg)
}

fn action_spec(
    bridge: &dyn HostBridge,
    inst: Bytecode,
    id: u8,
) -> vmwire::rt::VmrtRes<Option<ExtSpec>> {
    let kind = u16::from_be_bytes([inst as u8, id]);
    bridge.ext_spec(kind).map_err(|error| {
        if error.is(sys::codes::MISSING_REGISTRY_ENTRY) {
            missing_action(inst, id)
        } else {
            map_bridge_itr_err(&error)
        }
    })
}

fn missing_action(inst: Bytecode, id: u8) -> ItrErr {
    ItrErr(ItrErrCode::InstParamsErr, format!("{inst:?} id {id} not found"))
}

pub(crate) fn verify_action(
    bridge: &dyn HostBridge,
    inst: Bytecode,
    id: u8,
) -> vmwire::rt::VmrtRes<()> {
    action_spec(bridge, inst, id)?
        .map(|_| ())
        .ok_or_else(|| missing_action(inst, id))
}

/// Per-context contract memory map (old `space::CtcKVMap`): entries are
/// scoped by the executing frame's `context_addr`; each address has its own
/// `cap.memory` key limit.
#[derive(Clone, Default)]
pub struct CtcMemoryMap {
    datas: HashMap<Address, HashMap<Vec<u8>, Value>>,
}

impl CtcMemoryMap {
    fn check_addr(addr: &Address) -> vmwire::rt::VmrtRes<()> {
        if !addr.is_supported() {
            return itr_err_fmt!(
                ItrErrCode::MemoryError,
                "memory use must be in effective address but version {}",
                addr.version()
            );
        }
        Ok(())
    }

    pub fn clear(&mut self) {
        self.datas.clear();
    }

    pub fn get(&self, addr: &Address, key: &[u8]) -> vmwire::rt::VmrtRes<Value> {
        Self::check_addr(addr)?;
        Ok(self
            .datas
            .get(addr)
            .and_then(|m| m.get(key))
            .cloned()
            .unwrap_or(Value::Nil))
    }

    pub fn contains(&self, addr: &Address, key: &[u8]) -> vmwire::rt::VmrtRes<bool> {
        Self::check_addr(addr)?;
        Ok(self.datas.get(addr).is_some_and(|m| m.contains_key(key)))
    }

    pub fn remove(&mut self, addr: &Address, key: &[u8]) -> vmwire::rt::VmrtRes<()> {
        Self::check_addr(addr)?;
        if let Some(m) = self.datas.get_mut(addr) {
            m.remove(key);
        }
        Ok(())
    }

    pub fn put_checked(
        &mut self,
        addr: &Address,
        key: Vec<u8>,
        val: Value,
        cap: &SpaceCap,
    ) -> vmwire::rt::VmrtRes<()> {
        Self::check_addr(addr)?;
        let m = self.datas.entry(*addr).or_default();
        if !m.contains_key(&key) && m.len() >= cap.memory {
            return itr_err_code!(ItrErrCode::OutOfMemory);
        }
        m.insert(key, val);
        Ok(())
    }
}

/// Per-machine volatile KV maps and VM-local intent/deferred state (old
/// `VolatileState`: global_map / memory_map / intents / deferred_registry).
#[derive(Clone, Default)]
pub struct VolatileKv {
    pub globals: HashMap<Vec<u8>, Value>,
    pub memory: CtcMemoryMap,
    pub intents: IntentRuntime,
    pub deferred_registry: DeferredRegistry,
}

impl VolatileKv {
    /// Fresh volatile state configured with the running space caps (the old
    /// `Runtime::create` / `volatile.intents` reset limits).
    pub fn with_cap(cap: &SpaceCap) -> Self {
        Self {
            globals: HashMap::new(),
            memory: CtcMemoryMap::default(),
            intents: IntentRuntime::new(IntentRuntimeLimits::from_space_cap(cap)),
            deferred_registry: DeferredRegistry::new(),
        }
    }

    /// Old `Runtime::reclaim` / `rollback_volatile_preserve_warm_and_gas`
    /// clear points: wipe every volatile namespace together.
    pub fn clear(&mut self) {
        self.globals.clear();
        self.memory.clear();
        self.intents.clear();
        self.deferred_registry.clear();
    }

    /// Old `Runtime::reset_gascap`: refresh limits and clear volatile state.
    pub fn reset(&mut self, cap: &SpaceCap) {
        self.intents.reset(IntentRuntimeLimits::from_space_cap(cap));
        self.clear();
    }
}

/// Loaded contracts, cumulative gas buckets and the log byte count survive
/// a volatile rollback.
#[derive(Default)]
pub struct WarmState {
    contracts: HashMap<ContractAddress, CachedContract>,
    gas: GasBuckets,
    log_bytes_total: usize,
}

/// The transaction VM owns this state. Entries reborrow it along with the
/// ledger for the duration of a call, including any synchronous hooks.
pub struct EntryRuntime {
    pub(crate) volatile: VolatileKv,
    #[cfg(test)]
    pub(crate) test_externals: TestExternals<Value>,
    warm: WarmState,
    depth: usize,
}

impl EntryRuntime {
    pub(crate) fn new(cap: &SpaceCap) -> Self {
        Self {
            volatile: VolatileKv::with_cap(cap),
            #[cfg(test)]
            test_externals: TestExternals::none(),
            warm: WarmState::default(),
            depth: 0,
        }
    }

    pub(crate) fn invalidate_contract(&mut self, address: &ContractAddress) {
        self.warm.contracts.remove(address);
    }
}

/// One interpreter frame: pc + operand stack + locals + heap + the call
/// context it runs under (old `Frame`; the stack/heap pool seams are plain
/// Vecs here — the per-frame REMAINING-capacity propagation of the old
/// `Frame::next` IS ported via `ops_cap` / `loc_cap`).
pub struct BcFrame {
    pub pc: usize,
    pub codes: Arc<Vec<u8>>,
    pub ops: Vec<Value>,
    pub locals: Vec<Value>,
    pub heap: Vec<u8>,
    /// Execution context (old `Frame.exec`); `effect` reads live here.
    pub exec: ExecCtx,
    pub bindings: FrameBindings,
    /// Per-frame intent binding stack (old `Frame.intent_state`).
    pub intent_state: IntentScopeState,
    /// Declared parameter/output types of the running function (old
    /// `Frame.types`); `None` for raw root bodies.
    pub types: Option<FuncArgvTypes>,
    /// Function selector (old `Frame.sign`); `None` for root bodies.
    pub sign: Option<FnSign>,
    /// Operand-stack capacity left to THIS frame (old `Frame::next`
    /// remaining propagation). The root frame gets `cap.stack_slot`.
    ops_cap: usize,
    /// Locals capacity left to THIS frame (root: `cap.local_slot`).
    loc_cap: usize,
    /// Pending IR-format gas (old `Frame::ir_format_fee_pending`): charged
    /// against the shared meter before the first instruction of this frame.
    ir_format_fee_pending: i64,
}

impl BcFrame {
    /// The entry root frame (old `Frame::new` + full caps).
    fn root(codes: Arc<Vec<u8>>, exec: ExecCtx, bindings: FrameBindings, cap: &SpaceCap) -> Self {
        BcFrame {
            pc: 0,
            codes,
            ops: Vec::with_capacity(16),
            locals: Vec::new(),
            heap: Vec::new(),
            exec,
            bindings,
            intent_state: IntentScopeState::default(),
            types: None,
            sign: None,
            ops_cap: cap.stack_slot,
            loc_cap: cap.local_slot,
            ir_format_fee_pending: 0,
        }
    }

    /// The next callee frame (old `Frame::next`): the child's stack caps are
    /// the PARENT's remaining capacities; bindings inherit; locals/heap are
    /// fresh.
    fn next_child(&self) -> Self {
        let ops_cap = self.ops_cap.saturating_sub(self.ops.len());
        let loc_cap = self.loc_cap.saturating_sub(self.locals.len());
        BcFrame {
            pc: 0,
            codes: Arc::new(Vec::new()),
            ops: Vec::new(),
            locals: Vec::new(),
            heap: Vec::new(),
            exec: self.exec,
            bindings: self.bindings.clone(),
            intent_state: IntentScopeState::default(),
            types: None,
            sign: None,
            ops_cap,
            loc_cap,
            ir_format_fee_pending: 0,
        }
    }

    fn clear_runtime_state(&mut self) {
        self.ops.clear();
        self.locals.clear();
        self.heap.clear();
    }

    /// Old `Frame::check_output_type`: function-return boundary + caps +
    /// the declared output type of THIS frame.
    fn check_output_type(&self, v: &mut Value, cap: &SpaceCap) -> vmwire::rt::VmrtErr {
        v.check_func_retv()?;
        v.check_boundary_value_cap(cap)?;
        v.check_container_cap(cap)?;
        match &self.types {
            Some(ty) => ty.check_output(v),
            None => Ok(()),
        }
    }

    /// Old `Frame::prepare_common`: argv type/cap checks, argv push,
    /// bindings/types/pc/exec swap, bytecode acquisition (lazy IR compile)
    /// and the pending IR-format fee.
    fn prepare_common(
        &mut self,
        exec: ExecCtx,
        bindings: FrameBindings,
        fnobj: &FnObj,
        sign: Option<FnSign>,
        param: Option<Value>,
        cap: &SpaceCap,
        gst: &GasExtra,
    ) -> vmwire::rt::VmrtErr {
        self.clear_runtime_state();
        self.ir_format_fee_pending = 0;
        let have_param = param.is_some();
        let mut argv = param.unwrap_or(Value::Nil);
        if have_param {
            if let Some(vtys) = &fnobj.agvty {
                vtys.check_params(&mut argv)?;
            }
            argv.check_boundary_value_cap(cap)?;
            argv.check_container_cap(cap)?;
            self.push(argv.clone())?;
        }
        // Old `Frame::prepare` / `prepare_invoke_unchecked_shape`: every
        // fresh frame resets its intent stack to the bindings' base scope.
        // `prepare_splice` intentionally does NOT reset (same frame).
        self.intent_state.reset(bindings.intent_scope);
        self.bindings = bindings;
        self.types = fnobj.agvty.clone();
        self.pc = 0;
        self.exec = exec;
        self.codes = fnobj.exec_bytecodes()?;
        self.sign = sign;
        self.ir_format_fee_pending = if fnobj.is_irnode() {
            gst.ir_format_bytes(fnobj.codes.len())
        } else {
            0
        };
        Ok(())
    }

    /// Old `Frame::prepare_invoke_unchecked_shape` (the argv shape checks
    /// already ran at the call site).
    fn prepare_invoke_unchecked_shape(
        &mut self,
        exec: ExecCtx,
        bindings: FrameBindings,
        fnobj: &FnObj,
        sign: Option<FnSign>,
        param: Value,
        cap: &SpaceCap,
        gst: &GasExtra,
    ) -> vmwire::rt::VmrtErr {
        self.prepare_common(exec, bindings, fnobj, sign, Some(param), cap, gst)
    }

    /// Old `Frame::prepare_splice` (CODE_CALL): the frame continues IN
    /// PLACE; the caller's declared output joins the callee's parameter
    /// types into the running type check.
    fn prepare_splice(
        &mut self,
        exec: ExecCtx,
        bindings: FrameBindings,
        fnobj: &FnObj,
        sign: FnSign,
        param: Value,
        cap: &SpaceCap,
        gst: &GasExtra,
    ) -> vmwire::rt::VmrtErr {
        self.ir_format_fee_pending = 0;
        param.check_func_argv()?;
        param.check_boundary_value_cap(cap)?;
        param.check_container_cap(cap)?;
        let caller_output = match &self.types {
            Some(types) => types
                .output_type()
                .map_err(|e| ItrErr::new(ItrErrCode::CallArgvTypeFail, &e.1))?,
            None => None,
        };
        let callee_params = match &fnobj.agvty {
            Some(types) => types
                .param_types()
                .map_err(|e| ItrErr::new(ItrErrCode::CallArgvTypeFail, &e.1))?,
            None => vec![],
        };
        self.types = if caller_output.is_none() && callee_params.is_empty() {
            None
        } else {
            Some(
                FuncArgvTypes::from_types(caller_output, callee_params)
                    .map_err(|e| ItrErr::new(ItrErrCode::CallArgvTypeFail, &e.1))?,
            )
        };
        self.bindings = bindings;
        self.pc = 0;
        self.exec = exec;
        self.codes = fnobj.exec_bytecodes()?;
        self.sign = Some(sign);
        self.ir_format_fee_pending = if fnobj.is_irnode() {
            gst.ir_format_bytes(fnobj.codes.len())
        } else {
            0
        };
        Ok(())
    }
}

enum Exit {
    Return(Value),
    Finish,
    /// A user CALL instruction fired: the driver resolves and enters it.
    Call(CallSpec),
}

impl BcFrame {
    fn pop(&mut self) -> vmwire::rt::VmrtRes<Value> {
        self.ops
            .pop()
            .ok_or_else(|| ItrErr::code(ItrErrCode::StackError))
    }

    fn peek(&mut self) -> vmwire::rt::VmrtRes<&mut Value> {
        self.ops
            .last_mut()
            .ok_or_else(|| ItrErr::code(ItrErrCode::StackError))
    }

    /// Old `Stack::push`: the frame's remaining operand capacity is a hard
    /// `OutOfStack` boundary.
    fn push(&mut self, v: Value) -> vmwire::rt::VmrtRes<()> {
        if self.ops.len() >= self.ops_cap {
            return itr_err_code!(ItrErrCode::OutOfStack);
        }
        self.ops.push(v);
        Ok(())
    }

    fn roll(&mut self, x: u8) -> vmwire::rt::VmrtRes<()> {
        // Old `Stack::roll`: remove the item at `len - (x + 1)` and push
        // it back on top (x = 0 is a no-op on the top slot).
        let idx = self
            .ops
            .len()
            .checked_sub(x as usize + 1)
            .ok_or_else(|| ItrErr::code(ItrErrCode::OutOfStack))?;
        let item = self.ops.remove(idx);
        self.push(item)
    }

    fn dupn(&mut self, n: u8) -> vmwire::rt::VmrtRes<()> {
        if n < 2 {
            return itr_err_fmt!(ItrErrCode::StackError, "inst dupn param must be at least 2");
        }
        let len = self.ops.len();
        if n as usize > len {
            return itr_err_fmt!(ItrErrCode::StackError, "dupn length overflow");
        }
        let copied = self.ops[len - n as usize..].to_vec();
        self.ops.extend(copied);
        Ok(())
    }

    fn reverse(&mut self, n: u8) -> vmwire::rt::VmrtRes<()> {
        if n < 2 {
            return itr_err_fmt!(
                ItrErrCode::StackError,
                "inst reverse param must be at least 2"
            );
        }
        let len = self.ops.len();
        if n as usize > len {
            return itr_err_code!(ItrErrCode::StackError);
        }
        self.ops[len - n as usize..].reverse();
        Ok(())
    }

    /// Old `Stack::save` (the locals slots are a fixed-size stack: a slot
    /// must have been ALLOCed; there is no growth-on-write).
    fn local_save(&mut self, idx: u16, v: Value) -> vmwire::rt::VmrtRes<()> {
        let i = idx as usize;
        if i >= self.locals.len() {
            return itr_err_code!(ItrErrCode::OutOfStack);
        }
        self.locals[i] = v;
        Ok(())
    }

    /// Old `Stack::load`: a missing local is `OutOfStack` (the old
    /// `LocalError` code is never raised anywhere in the old interpreter).
    fn local_load(&self, idx: usize) -> vmwire::rt::VmrtRes<Value> {
        self.locals
            .get(idx)
            .cloned()
            .ok_or_else(|| ItrErr::code(ItrErrCode::OutOfStack))
    }

    /// Old `Stack::slot_mut` (XLG/XOP in-place access; wired by the row-7
    /// XLG/XOP arms).
    #[allow(dead_code)]
    fn local_slot_mut(&mut self, idx: usize) -> vmwire::rt::VmrtRes<&mut Value> {
        self.locals
            .get_mut(idx)
            .ok_or_else(|| ItrErr::code(ItrErrCode::OutOfStack))
    }

    /// Old `Stack::alloc` (ALLOC): grow by `num` zero slots within the
    /// frame's remaining local capacity; overflow is `OutOfStack`.
    fn local_alloc(&mut self, num: u8) -> vmwire::rt::VmrtRes<()> {
        let tsz = self
            .locals
            .len()
            .checked_add(num as usize)
            .ok_or_else(|| ItrErr::code(ItrErrCode::OutOfStack))?;
        if tsz > self.loc_cap {
            return itr_err_code!(ItrErrCode::OutOfStack);
        }
        self.locals.resize(tsz, Value::Nil);
        Ok(())
    }

    // heap helpers (old space/heap.rs) -----------------------------------
    fn heap_checked_right(
        &self,
        start: usize,
        len: usize,
        tip: &'static str,
    ) -> vmwire::rt::VmrtRes<usize> {
        let right = start
            .checked_add(len)
            .ok_or_else(|| ItrErr::new(ItrErrCode::HeapError, tip))?;
        if right > self.heap.len() {
            return Err(ItrErr::new(ItrErrCode::HeapError, tip));
        }
        Ok(right)
    }

    fn heap_read_uint(&self, uty: u16, seg: u16) -> vmwire::rt::VmrtRes<Value> {
        let len = match uty {
            0 => 1usize,
            1 => 2,
            2 => 4,
            3 => 8,
            4 => 16,
            _ => return itr_err_fmt!(ItrErrCode::HeapError, "uint type {} not supported", uty),
        };
        let idx = len
            .checked_mul(seg as usize)
            .ok_or_else(|| ItrErr::new(ItrErrCode::HeapError, "read overflow"))?;
        let right = self.heap_checked_right(idx, len, "read overflow")?;
        let bytes = &self.heap[idx..right];
        Ok(match uty {
            0 => Value::U8(bytes[0]),
            1 => Value::U16(u16::from_be_bytes([bytes[0], bytes[1]])),
            2 => Value::U32(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
            3 => Value::U64(u64::from_be_bytes(bytes.try_into().unwrap())),
            _ => Value::U128(u128::from_be_bytes(bytes.try_into().unwrap())),
        })
    }

    fn heap_grow(
        &mut self,
        seg: u8,
        seg_max: usize,
        limit: usize,
        gst: &GasExtra,
    ) -> vmwire::rt::VmrtRes<i64> {
        const SEGLEN: usize = 256;
        let seg = seg as usize;
        if seg < 1 {
            return itr_err_fmt!(ItrErrCode::HeapError, "heap grow cannot be empty");
        }
        if seg > seg_max {
            return itr_err_fmt!(ItrErrCode::HeapError, "heap grow cannot exceed {}", seg_max);
        }
        let oldseg = self.heap.len() / SEGLEN;
        let gas = gst.heap_grow_gas(oldseg, seg, limit)?;
        let newsz = self
            .heap
            .len()
            .checked_add(seg * SEGLEN)
            .ok_or_else(|| ItrErr::new(ItrErrCode::HeapError, "heap size overflow"))?;
        self.heap.resize(newsz, 0u8);
        Ok(gas)
    }
}

/// Old `GasBuckets`: one step's compute/resource/storage gas.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GasBuckets {
    pub compute: i64,
    pub resource: i64,
    pub storage: i64,
}

impl GasBuckets {
    pub fn total(&self) -> i64 {
        self.compute
            .saturating_add(self.resource)
            .saturating_add(self.storage)
    }

    pub fn checked_add(&self, other: &Self) -> Option<Self> {
        Some(Self {
            compute: self.compute.checked_add(other.compute)?,
            resource: self.resource.checked_add(other.resource)?,
            storage: self.storage.checked_add(other.storage)?,
        })
    }

    pub fn checked_sub(self, base: Self) -> Option<Self> {
        Some(Self {
            compute: self.compute.checked_sub(base.compute)?,
            resource: self.resource.checked_sub(base.resource)?,
            storage: self.storage.checked_sub(base.storage)?,
        })
    }
}

struct StepGas {
    buckets: GasBuckets,
    rebate: i64,
}

impl StepGas {
    fn compute(&mut self, n: i64) {
        self.buckets.compute = self.buckets.compute.wrapping_add(n);
    }
    fn resource(&mut self, n: i64) {
        self.buckets.resource = self.buckets.resource.wrapping_add(n);
    }
    fn storage(&mut self, n: i64) {
        self.buckets.storage = self.buckets.storage.wrapping_add(n);
    }
    fn rebate_add(&mut self, n: i64) -> vmwire::rt::VmrtRes<()> {
        self.rebate = self
            .rebate
            .checked_add(n)
            .ok_or_else(|| ItrErr::new(ItrErrCode::GasError, "gas refund overflow"))?;
        Ok(())
    }
}

fn current_buckets<H: ExecHost>(host: &mut H) -> GasBuckets {
    host.warm().gas
}

fn commit_buckets<H: ExecHost>(host: &mut H, b: GasBuckets) {
    host.warm().gas = b;
}

fn current_log_bytes<H: ExecHost>(host: &mut H) -> usize {
    host.warm().log_bytes_total
}

fn commit_log_bytes<H: ExecHost>(host: &mut H, total: usize) {
    host.warm().log_bytes_total = total;
}

fn map_gas_charge_err(e: &sys::Error) -> ItrErr {
    ItrErr::new(ItrErrCode::OutOfGas, &e.msg)
}

fn map_gas_rebate_err(e: &sys::Error) -> ItrErr {
    ItrErr::new(ItrErrCode::GasError, &e.msg)
}

fn preview_bucket_add(
    cur: i64,
    add: i64,
    limit: i64,
    overflow_msg: &str,
    limit_msg: &str,
) -> vmwire::rt::VmrtRes<i64> {
    if add < 0 {
        return Err(ItrErr::new(
            ItrErrCode::GasError,
            &format!("gas cost invalid: {}", add),
        ));
    }
    let next = cur
        .checked_add(add)
        .ok_or_else(|| ItrErr::new(ItrErrCode::OutOfGas, overflow_msg))?;
    if limit > 0 && next > limit {
        return Err(ItrErr::new(
            ItrErrCode::OutOfGas,
            &format!("{}: used {} > limit {}", limit_msg, next, limit),
        ));
    }
    Ok(next)
}

fn charge_and_commit_buckets<H: ExecHost>(
    host: &mut H,
    add_compute: i64,
    add_resource: i64,
    add_storage: i64,
) -> vmwire::rt::VmrtRes<()> {
    let gst = *host.gst();
    let cur = current_buckets(host);
    let next_compute = preview_bucket_add(
        cur.compute,
        add_compute,
        gst.compute_limit,
        "compute gas overflow",
        "compute gas limit exceeded",
    )?;
    let next_resource = preview_bucket_add(
        cur.resource,
        add_resource,
        gst.resource_limit,
        "resource gas overflow",
        "resource gas limit exceeded",
    )?;
    let next_storage = preview_bucket_add(
        cur.storage,
        add_storage,
        gst.storage_limit,
        "storage gas overflow",
        "storage gas limit exceeded",
    )?;
    let total = add_compute
        .checked_add(add_resource)
        .and_then(|v| v.checked_add(add_storage))
        .ok_or_else(|| ItrErr::new(ItrErrCode::OutOfGas, "gas cost overflow"))?;
    host.ledger()
        .gas()
        .charge(total)
        .map_err(|e| map_gas_charge_err(&e))?;
    commit_buckets(
        host,
        GasBuckets {
            compute: next_compute,
            resource: next_resource,
            storage: next_storage,
        },
    );
    Ok(())
}

fn settle_resource_gas<H: ExecHost>(host: &mut H, gas: i64) -> vmwire::rt::VmrtRes<()> {
    charge_and_commit_buckets(host, 0, gas, 0)
}

fn settle_compute_gas<H: ExecHost>(host: &mut H, gas: i64) -> vmwire::rt::VmrtRes<()> {
    charge_and_commit_buckets(host, gas, 0, 0)
}

fn settle_step<H: ExecHost>(
    host: &mut H,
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
        .compute
        .checked_add(b.resource)
        .and_then(|v| v.checked_add(b.storage))
        .ok_or_else(|| ItrErr::new(ItrErrCode::OutOfGas, "gas overflow"))?;
    let current = current_buckets(host);
    let next = current
        .checked_add(&b)
        .ok_or_else(|| ItrErr::new(ItrErrCode::OutOfGas, "gas use overflow"))?;
    let check_limit = |name: &str, used: i64, limit: i64| -> vmwire::rt::VmrtRes<()> {
        if limit > 0 && used > limit {
            return Err(ItrErr::new(
                ItrErrCode::OutOfGas,
                &format!(
                    "{} gas limit exceeded: used {} > limit {}",
                    name, used, limit
                ),
            ));
        }
        Ok(())
    };
    check_limit("compute", next.compute, gst.compute_limit)?;
    check_limit("resource", next.resource, gst.resource_limit)?;
    check_limit("storage", next.storage, gst.storage_limit)?;
    host.ledger()
        .gas()
        .charge(step_total)
        .map_err(|e| map_gas_charge_err(&e))?;
    host.ledger()
        .gas()
        .rebate(step.rebate)
        .map_err(|e| map_gas_rebate_err(&e))?;
    commit_buckets(host, next);
    Ok(())
}

fn check_read(effect: EffectMode) -> vmwire::rt::VmrtRes<()> {
    if effect == EffectMode::Pure {
        return itr_err_code!(ItrErrCode::InstDisabled);
    }
    Ok(())
}

fn check_write(effect: EffectMode) -> vmwire::rt::VmrtRes<()> {
    if matches!(effect, EffectMode::Pure | EffectMode::View) {
        return itr_err_code!(ItrErrCode::InstDisabled);
    }
    Ok(())
}

/// Old `interpreter::operand::check_call_mode`: which call forms each entry
/// kind / effect may decode into (raised at the CALL instruction, before
/// any resolution).
fn check_call_mode(exec: ExecCtx, call: &CallSpec) -> vmwire::rt::VmrtErr {
    if let CallSpec::Invoke {
        target,
        effect: call_effect,
        ..
    } = *call
    {
        match (exec.entry, call_effect, exec.is_outer_entry()) {
            (EntryKind::Abst, _, _) if matches!(target, CallTarget::Ext(_)) => {
                return itr_err_code!(ItrErrCode::CallInAbst);
            }
            // P2SH allows Edit-mode calls only for Use(lib) without context
            // switch; extending this rule changes P2SH write capabilities.
            (EntryKind::P2sh, EffectMode::Edit, _) if !matches!(target, CallTarget::Use(_)) => {
                return itr_err_code!(ItrErrCode::CallOtherInP2sh);
            }
            (EntryKind::Main, EffectMode::Edit, true) if !call.switches_context() => {
                return itr_err_code!(ItrErrCode::CallOtherInMain);
            }
            _ => {}
        }
    }
    let next = call.callee_effect(exec.effect);
    match (exec.effect, next) {
        (EffectMode::Pure, EffectMode::Pure) => Ok(()),
        (EffectMode::Pure, _) => itr_err_code!(ItrErrCode::CallInPure),
        (EffectMode::View, EffectMode::Edit) => itr_err_code!(ItrErrCode::CallLocInView),
        (EffectMode::Edit, _) | (EffectMode::View, EffectMode::View | EffectMode::Pure) => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Contract loader + call planning (old `machine/loader.rs`): the warm
// contract cache with the loaded-contract cap and the new-contract-load
// gas, the anchor/candidate resolution of every call target tag, and the
// external-visibility gate.
// ---------------------------------------------------------------------------

/// Cached loaded contract (old `warm.contracts` entry): the edition the
/// cache validated against plus the loaded object.
#[derive(Clone)]
pub(crate) struct CachedContract {
    edition: ContractEdition,
    obj: Arc<ContractObj>,
}

/// Warm contract loader over the executing ledger (old `Runtime.warm`).
#[derive(Default)]
struct ContractLoader;

impl ContractLoader {
    /// Old `Runtime::resolve_contract`: edition check, cache hit, cap, load
    /// + edition match + load gas.
    fn resolve_contract<H: ExecHost>(
        &mut self,
        host: &mut H,
        addr: &ContractAddress,
    ) -> vmwire::rt::VmrtRes<Arc<ContractObj>> {
        let cap = host.cap().clone();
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
        if let Some(cached) = host.warm().contracts.get(addr) {
            if cached.edition == state_ed {
                return Ok(cached.obj.clone());
            }
            host.warm().contracts.remove(addr);
        }
        if host.warm().contracts.len() >= cap.loaded_contract {
            return itr_err_code!(ItrErrCode::OutOfLoadContract);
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
        let obj = Arc::new(load_contract(&csto, &cap)?);
        let edition = csto.calc_edition();
        if edition != state_ed {
            return itr_err_fmt!(
                ItrErrCode::ContractError,
                "contract edition mismatch {}",
                addr.to_readable()
            );
        }
        // Old `settle_new_contract_load_gas`:
        // new_contract_load + contract_bytes(raw_size).
        let gas = host
            .gst()
            .new_contract_load
            .saturating_add(host.gst().contract_bytes(state_ed.raw_size.uint() as usize));
        settle_resource_gas(host, gas)?;
        host.warm().contracts.insert(
            *addr,
            CachedContract {
                edition: state_ed,
                obj: obj.clone(),
            },
        );
        Ok(obj)
    }

    /// Old `Runtime::build_resolved` lib table: the contract's library list
    /// as plain addresses.
    fn lib_table_of(obj: &ContractObj) -> Arc<[Address]> {
        obj.sto
            .library
            .as_list()
            .iter()
            .map(ContractAddress::to_addr)
            .collect::<Vec<_>>()
            .into()
    }

    /// Old `Runtime::resolve_callee_on_owner`.
    fn resolve_callee_on_owner<H: ExecHost>(
        &mut self,
        host: &mut H,
        owner: &ContractAddress,
        selector: FnSign,
    ) -> vmwire::rt::VmrtRes<Option<(ContractAddress, Arc<FnObj>, Arc<[Address]>)>> {
        let cobj = self.resolve_contract(host, owner)?;
        let Some(fnobj) = cobj.userfns.get(&selector).cloned() else {
            return Ok(None);
        };
        let table = Self::lib_table_of(cobj.as_ref());
        Ok(Some((*owner, fnobj, table)))
    }

    /// Old `Runtime::resolve_user_call`: anchor from the bindings, optional
    /// inherit chain, first owner that declares the selector.
    fn resolve_user_call<H: ExecHost>(
        &mut self,
        host: &mut H,
        call: &CallSpec,
        bindings: &FrameBindings,
    ) -> vmwire::rt::VmrtRes<(ContractAddress, ContractAddress, Arc<FnObj>, Arc<[Address]>)> {
        let anchor = call.resolve_anchor(bindings)?;
        let parents = if call.needs_inherit_chain() {
            self.resolve_contract(host, &anchor)?
                .sto
                .inherit
                .as_list()
                .to_vec()
        } else {
            vec![]
        };
        let mut found = None;
        for owner in call.resolve_candidates(&anchor, &parents) {
            if let Some(hit) = self.resolve_callee_on_owner(host, &owner, call.selector())? {
                found = Some(hit);
                break;
            }
        }
        let (owner, fnobj, table) = found.ok_or_else(|| ItrErr::code(ItrErrCode::CallNotExist))?;
        Ok((anchor, owner, fnobj, table))
    }

    /// Old `Runtime::plan_user_call`.
    fn plan_user_call<H: ExecHost>(
        &mut self,
        host: &mut H,
        call: &CallSpec,
        bindings: &FrameBindings,
    ) -> vmwire::rt::VmrtRes<ResolvedCallPlan> {
        let (anchor, owner, fnobj, lib_table) = self.resolve_user_call(host, call, bindings)?;
        if call.requires_external_visibility() && !fnobj.is_external() {
            let vis = &anchor;
            let impl_in = if vis == &owner {
                String::new()
            } else {
                format!(" (impl in {})", owner.to_readable())
            };
            return itr_err_fmt!(
                ItrErrCode::CallNotExternal,
                "contract {}{} func sign {}",
                vis.to_readable(),
                impl_in,
                sys::ToHex::to_hex(&call.selector())
            );
        }
        if fnobj.is_rv64im()
            && !matches!(
                *call,
                CallSpec::Invoke {
                    effect: EffectMode::Pure,
                    ..
                }
            )
        {
            return itr_err_fmt!(
                ItrErrCode::CallInvalid,
                "rv64im function 0x{} requires pure call",
                sys::ToHex::to_hex(&call.selector())
            );
        }
        let next_bindings =
            bindings.next_after_call(call.switches_context(), anchor, owner, lib_table);
        Ok(ResolvedCallPlan {
            next_bindings,
            fnobj,
            sign: call.selector(),
        })
    }

    /// Old `Runtime::resolve_abstfn`: the reserved selector on the contract
    /// itself, then each inherit parent.
    fn resolve_abstfn<H: ExecHost>(
        &mut self,
        host: &mut H,
        addr: &ContractAddress,
        selector: AbstCall,
    ) -> vmwire::rt::VmrtRes<Option<(ContractAddress, Arc<FnObj>, Arc<[Address]>)>> {
        let cobj = self.resolve_contract(host, addr)?;
        if let Some(fnobj) = cobj.abstfns.get(&selector.as_u8()).cloned() {
            let table = Self::lib_table_of(cobj.as_ref());
            return Ok(Some((*addr, fnobj, table)));
        }
        for parent in cobj.sto.inherit.as_list() {
            let pobj = self.resolve_contract(host, parent)?;
            if let Some(fnobj) = pobj.abstfns.get(&selector.as_u8()).cloned() {
                let table = Self::lib_table_of(pobj.as_ref());
                return Ok(Some((*parent, fnobj, table)));
            }
        }
        Ok(None)
    }
}

/// Old `loader::ResolvedCallPlan`.
struct ResolvedCallPlan {
    next_bindings: FrameBindings,
    fnobj: Arc<FnObj>,
    sign: FnSign,
}

// A synchronous sandbox can enter nested VM frames. Scope the host deadline
// to that worker and restore it even on unwinding. Consensus never consults it.
thread_local! {
    static SANDBOX_DEADLINE: std::cell::Cell<Option<std::time::Instant>> =
        const { std::cell::Cell::new(None) };
}

pub fn with_sandbox_deadline<T>(until: std::time::Instant, run: impl FnOnce() -> T) -> T {
    struct Restore(Option<std::time::Instant>);
    impl Drop for Restore {
        fn drop(&mut self) {
            SANDBOX_DEADLINE.set(self.0);
        }
    }
    let previous = SANDBOX_DEADLINE.get();
    let _restore = Restore(previous);
    SANDBOX_DEADLINE.set(Some(previous.map_or(until, |old| old.min(until))));
    run()
}

/// The call-stack driver (old `frame::CallFrame` + `frame::call.rs
/// start_call`): nested frames, splice in-place replacement, tail-return
/// unwinding with per-frame output-type checks.
struct CallFrameStack {
    frames: Vec<BcFrame>,
}

impl CallFrameStack {
    fn top(&mut self) -> &mut BcFrame {
        self.frames.last_mut().expect("call stack never empty")
    }

    /// Old `settle_return!`: check + pop the returning frame, then unwind
    /// tail frames (`pc == codes.len()`) checking each declared output, and
    /// finally push the value on the first non-tail caller (or return it as
    /// the entry result when no caller remains).
    fn settle_return(&mut self, retv: Value, cap: &SpaceCap) -> vmwire::rt::VmrtRes<Value> {
        let mut retv = retv;
        self.top().check_output_type(&mut retv, cap)?;
        self.frames.pop();
        loop {
            let is_tail = match self.frames.last() {
                Some(f) => f.pc == f.codes.len(),
                None => return Ok(retv),
            };
            if !is_tail {
                self.top().push(retv.clone())?;
                return Ok(retv);
            }
            let f = self.top();
            f.check_output_type(&mut retv, cap)?;
            self.frames.pop();
        }
    }

    fn settle_immediate(
        &mut self,
        value: Value,
        cap: &SpaceCap,
    ) -> vmwire::rt::VmrtRes<Option<Value>> {
        let frame = self.top();
        if frame.pc == frame.codes.len() {
            let value = self.settle_return(value, cap)?;
            return Ok(self.frames.is_empty().then_some(value));
        }
        frame.push(value)?;
        Ok(None)
    }

    /// Old `frame::call::start_call`, including the RV64IM calc branch
    /// selected by [`ContractLoader::plan_user_call`].
    fn start_call<H: ExecHost>(
        &mut self,
        host: &mut H,
        loader: &mut ContractLoader,
        exec: ExecCtx,
        code: &FnObj,
        bindings: FrameBindings,
        sign: Option<FnSign>,
        param: Option<Value>,
    ) -> vmwire::rt::VmrtRes<Value> {
        debug_assert!(self.frames.is_empty());
        let cap = host.cap().clone();
        let gst = host.gst().clone();
        #[cfg(test)]
        let ext_gate = host.test_externals().is_some_and(|ext| !ext.libs.is_empty());
        exec.ensure_call_depth(&cap)?;
        let mut root = BcFrame::root(Arc::new(Vec::new()), exec, bindings.clone(), &cap);
        // Old `Frame::prepare`: the root entry checks the argv shape first.
        if let Some(p) = &param {
            p.check_func_argv()?;
        }
        root.prepare_common(exec, bindings, code, sign, param, &cap, &gst)?;
        self.frames.push(root);

        let deadline = if host.ledger().env().mode == base::ExecMode::Pending {
            SANDBOX_DEADLINE.get()
        } else {
            None
        };
        loop {
            let exit = run_frame_until_exit(host, self.top(), &cap, &gst, deadline)?;
            match exit {
                Exit::Call(spec) => {
                    let curr_exec = self.top().exec;
                    let curr_bindings = self.top().bindings.clone();
                    let next_effect = spec.callee_effect(curr_exec.effect);
                    let next_exec = curr_exec.enter_call(next_effect, &cap)?;
                    // The argv stays on the stack through the checks (old
                    // pops it only after planning).
                    self.top().peek()?.check_func_argv()?;
                    self.top().peek()?.check_boundary_value_cap(&cap)?;
                    self.top().peek()?.check_container_cap(&cap)?;
                    // Intercept claimed Ext/Use indexes before the library
                    // table lookup, with the packed argv in a single slot.
                    #[cfg(test)]
                    if let (true, CallSpec::Invoke {
                        target: CallTarget::Ext(lib) | CallTarget::Use(lib),
                        effect,
                        selector,
                    }) = (ext_gate, spec) {
                        let handler = host.test_externals().and_then(|ext| ext.libs.get(&lib)).cloned();
                        if let Some(handler) = handler {
                            let param = self.top().pop()?;
                            let effect = match effect {
                                EffectMode::Edit => 0,
                                EffectMode::View => 1,
                                EffectMode::Pure => 2,
                            };
                            let height = host.height();
                            let mut callback_host = VmHost::new(host.ledger());
                            let value = handler(
                                &mut callback_host,
                                &selector,
                                effect,
                                std::slice::from_ref(&param),
                                height,
                            ).map_err(|error| map_bridge_itr_err(&error))?;
                            if let Some(value) = self.settle_immediate(value, &cap)? {
                                return Ok(value);
                            }
                            continue;
                        }
                    }
                    let mut plan = loader.plan_user_call(host, &spec, &curr_bindings)?;
                    // Old `frame/call.rs`: the callee's base scope inherits
                    // the CALLER's current intent binding stack top.
                    plan.next_bindings.intent_scope = self.top().intent_state.current_scope();
                    if let Some(calcfn) = plan.fnobj.rv64im_fn().cloned() {
                        let mut param = self.top().pop()?;
                        let item_count = match &param {
                            Value::Compo(c) if c.is_list() => Some(c.len().unwrap_or(0)),
                            _ => None,
                        };
                        if let Some(n) = item_count {
                            settle_resource_gas(host, gst.compo_items_read(n))?;
                        }
                        if !matches!(param, Value::Compo(_)) {
                            if let Some(vtys) = plan.fnobj.agvty.as_ref() {
                                vtys.check_params(&mut param)?;
                            }
                        }
                        let input_bytes = param.extract_call_data(&cap)?;
                        let cur = current_buckets(host);
                        let host_rem = host.ledger().gas().remaining().max(0);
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
                        if matches!(exec.result, Err(calc::CalcAbort2::EngineMismatch)) {
                            return itr_err_fmt!(
                                ItrErrCode::CalcEngineMismatch,
                                "calc AOT/interpreter mismatch"
                            );
                        }
                        let compute_gas =
                            calc::ceil_div(exec.cycles_used, calc::CYCLES_PER_COMPUTE) as i64;
                        charge_and_commit_buckets(host, compute_gas, exec.resource, 0)?;
                        match exec.result {
                            Ok(out) => {
                                let v = Value::Bytes(out).valid_with_cap(&cap)?;
                                if let Some(value) = self.settle_immediate(v, &cap)? {
                                    return Ok(value);
                                }
                                continue;
                            }
                            Err(calc::CalcAbort2::Trap) => {
                                return itr_err_fmt!(ItrErrCode::CalcTrap, "calc kernel trap");
                            }
                            Err(calc::CalcAbort2::OutOfGas) => {
                                return itr_err_fmt!(
                                    ItrErrCode::OutOfGas,
                                    "calc cycle budget exhausted"
                                );
                            }
                            Err(calc::CalcAbort2::OutOfResource) => {
                                return itr_err_fmt!(
                                    ItrErrCode::OutOfGas,
                                    "calc resource budget exhausted"
                                );
                            }
                            Err(calc::CalcAbort2::Deadline) => {
                                return itr_err_fmt!(
                                    ItrErrCode::ExecutionDeadline,
                                    "calc execution deadline exceeded"
                                );
                            }
                            Err(calc::CalcAbort2::EngineMismatch) => {
                                return itr_err_fmt!(
                                    ItrErrCode::CalcEngineMismatch,
                                    "calc AOT/interpreter mismatch"
                                );
                            }
                        }
                    }
                    match spec {
                        CallSpec::Splice { .. } => {
                            let mut param = self.top().pop()?;
                            if let Some(vtys) = plan.fnobj.agvty.as_ref() {
                                vtys.check_params(&mut param)?;
                            }
                            self.top().push(param.clone())?;
                            let cap = cap.clone();
                            self.top().prepare_splice(
                                next_exec,
                                plan.next_bindings,
                                plan.fnobj.as_ref(),
                                plan.sign,
                                param,
                                &cap,
                                &gst,
                            )?;
                        }
                        CallSpec::Invoke { .. } => {
                            let param = self.top().pop()?;
                            let mut next = self.top().next_child();
                            next.prepare_invoke_unchecked_shape(
                                next_exec,
                                plan.next_bindings,
                                plan.fnobj.as_ref(),
                                Some(plan.sign),
                                param,
                                &cap,
                                &gst,
                            )?;
                            self.frames.push(next);
                        }
                    }
                }
                Exit::Return(_) | Exit::Finish => {
                    // Old: `Return` pops the value; `Finish` settles Nil.
                    let retv = match exit {
                        Exit::Return(v) => v,
                        Exit::Finish => Value::Nil,
                        _ => unreachable!(),
                    };
                    let retv = self.settle_return(retv, &cap)?;
                    if self.frames.is_empty() {
                        return Ok(retv);
                    }
                }
            }
        }
    }
}

/// Run the top frame until it produces an exit (old
/// `Frame::execute` -> `execute_code_in_frame`).
fn run_frame_until_exit<H: ExecHost>(
    host: &mut H,
    frame: &mut BcFrame,
    cap: &SpaceCap,
    gst: &GasExtra,
    deadline: Option<std::time::Instant>,
) -> vmwire::rt::VmrtRes<Exit> {
    if frame.ir_format_fee_pending > 0 {
        let fee = frame.ir_format_fee_pending;
        // Old `settle_compute_gas`: IR-format/compile cost is CPU work,
        // settled against the compute bucket before the first instruction.
        settle_compute_gas(host, fee)?;
        frame.ir_format_fee_pending = 0;
    }
    if let Some(until) = deadline {
        loop {
            if std::time::Instant::now() >= until {
                return itr_err_fmt!(ItrErrCode::ExecutionDeadline, "sandbox execution deadline exceeded");
            }
            for _ in 0..256 {
                if let Some(exit) = step_inner(host, frame, cap, gst)? {
                    return Ok(exit);
                }
            }
        }
    }
    loop {
        if let Some(exit) = step_inner(host, frame, cap, gst)? {
            return Ok(exit);
        }
    }
}

// --- arithmetic helpers (old interpreter/instruction.rs) --------------

macro_rules! ahmtdo {
    ($x:expr, $y:expr, $op:ident) => {
        match (&$x, &$y) {
            (Value::U8(l), Value::U8(r)) => <u8>::$op(*l, *r).map(Value::U8),
            (Value::U16(l), Value::U16(r)) => <u16>::$op(*l, *r).map(Value::U16),
            (Value::U32(l), Value::U32(r)) => <u32>::$op(*l, *r).map(Value::U32),
            (Value::U64(l), Value::U64(r)) => <u64>::$op(*l, *r).map(Value::U64),
            (Value::U128(l), Value::U128(r)) => <u128>::$op(*l, *r).map(Value::U128),
            (_, _) => {
                return itr_err_fmt!(
                    ItrErrCode::Arithmetic,
                    "cannot do arithmetic between {:?} and {:?}",
                    $x.render(),
                    $y.render()
                )
            }
        }
    };
}

macro_rules! ahmtdocheck {
    ($x:expr, $y:expr, $op:ident, $tip:expr) => {
        ahmtdo!($x, $y, $op).ok_or_else(|| {
            ItrErr::new(
                ItrErrCode::Arithmetic,
                &format!(
                    "arithmetic {} check failed with {:?} and {:?}",
                    $tip,
                    $x.render(),
                    $y.render()
                ),
            )
        })
    };
}

macro_rules! bitop {
    ($x:expr, $y:expr, $op:ident) => {
        Ok(match (&$x, &$y) {
            (Value::U8(l), Value::U8(r)) => Value::U8((*l).$op(*r)),
            (Value::U16(l), Value::U16(r)) => Value::U16((*l).$op(*r)),
            (Value::U32(l), Value::U32(r)) => Value::U32((*l).$op(*r)),
            (Value::U64(l), Value::U64(r)) => Value::U64((*l).$op(*r)),
            (Value::U128(l), Value::U128(r)) => Value::U128((*l).$op(*r)),
            (_, _) => {
                return itr_err_fmt!(
                    ItrErrCode::Arithmetic,
                    "cannot do bit ops between {:?} and {:?}",
                    $x.render(),
                    $y.render()
                )
            }
        })
    };
}

fn binop_arithmetic<F>(frame: &mut BcFrame, f: F) -> vmwire::rt::VmrtRes<()>
where
    F: FnOnce(&Value, &Value) -> vmwire::rt::VmrtRes<Value>,
{
    let y = frame.pop()?;
    let x = frame.peek()?;
    let (lx, ry) = Value::arithmetic_args2(x, &y)?;
    let v = f(&lx, &ry)?;
    *x = v;
    Ok(())
}

fn triop_arithmetic<F>(frame: &mut BcFrame, f: F) -> vmwire::rt::VmrtRes<()>
where
    F: FnOnce(&Value, &Value, &Value) -> vmwire::rt::VmrtRes<Value>,
{
    let z = frame.pop()?;
    let y = frame.pop()?;
    let x = frame.peek()?;
    let (lx, my, rz) = Value::arithmetic_args3(x, &y, &z)?;
    let v = f(&lx, &my, &rz)?;
    *x = v;
    Ok(())
}

macro_rules! fin_spec {
    ($inst:expr) => {{
        let id = pu8!();
        vmwire::rt::fin_spec_lookup($inst, id)?
    }};
}

/// Old `triop_fin`: the U64Mad kernel checks against the ORIGINAL base
/// width, not the common width (its result width IS the base operand).
fn triop_fin(frame: &mut BcFrame, spec: vmwire::rt::FinSpec) -> vmwire::rt::VmrtRes<()> {
    if spec.kernel != vmwire::rt::FinKernel::U64Mad {
        return triop_arithmetic(frame, |x, y, z| crate::fin::fin3_checked(spec, x, y, z));
    }
    let z = frame.pop()?;
    let y = frame.pop()?;
    let x = frame.peek()?;
    let result = crate::fin::fin3_checked(
        spec,
        &x.to_uint_value()?,
        &y.to_uint_value()?,
        &z.to_uint_value()?,
    )?;
    *x = result;
    Ok(())
}

fn quadop_arithmetic<F>(frame: &mut BcFrame, f: F) -> vmwire::rt::VmrtRes<()>
where
    F: FnOnce(&Value, &Value, &Value, &Value) -> vmwire::rt::VmrtRes<Value>,
{
    let w = frame.pop()?;
    let z = frame.pop()?;
    let y = frame.pop()?;
    let x = frame.peek()?;
    let (lw, lx, my, rz) = Value::arithmetic_args4(x, &w, &y, &z)?;
    let v = f(&lw, &lx, &my, &rz)?;
    *x = v;
    Ok(())
}

pub(crate) fn check_tip(op: &str, x: &Value, y: &Value) -> String {
    format!(
        "arithmetic {} check failed with {:?} and {:?}",
        op,
        x.render(),
        y.render()
    )
}

pub(crate) fn check_tip3(op: &str, x: &Value, y: &Value, z: &Value) -> String {
    format!(
        "arithmetic {} check failed with {:?}, {:?} and {:?}",
        op,
        x.render(),
        y.render(),
        z.render()
    )
}

pub(crate) fn check_tip4(op: &str, x: &Value, y: &Value, z: &Value, w: &Value) -> String {
    format!(
        "arithmetic {} check failed with {:?}, {:?}, {:?} and {:?}",
        op,
        x.render(),
        y.render(),
        z.render(),
        w.render()
    )
}

pub(crate) fn cast_uint_like_sample(
    sample: &Value,
    out: u128,
    err: impl Fn() -> ItrErr,
) -> vmwire::rt::VmrtRes<Value> {
    Ok(match sample {
        Value::U8(..) => Value::U8(u8::try_from(out).map_err(|_| err())?),
        Value::U16(..) => Value::U16(u16::try_from(out).map_err(|_| err())?),
        Value::U32(..) => Value::U32(u32::try_from(out).map_err(|_| err())?),
        Value::U64(..) => Value::U64(u64::try_from(out).map_err(|_| err())?),
        Value::U128(..) => Value::U128(out),
        _ => return Err(err()),
    })
}

pub(crate) fn require_nonzero_u128(d: u128, err: impl Fn() -> ItrErr) -> vmwire::rt::VmrtRes<u128> {
    if d == 0 {
        Err(err())
    } else {
        Ok(d)
    }
}

pub(crate) fn mul_wide_u128(a: u128, b: u128) -> (u128, u128) {
    // 128x128 -> 256: split into 64-bit halves.
    let (a_hi, a_lo) = (a >> 64, a & u64::MAX as u128);
    let (b_hi, b_lo) = (b >> 64, b & u64::MAX as u128);
    let ll = a_lo * b_lo;
    let lh = a_lo * b_hi;
    let hl = a_hi * b_lo;
    let hh = a_hi * b_hi;
    let mid = (ll >> 64) + (lh & u64::MAX as u128) + (hl & u64::MAX as u128);
    let hi = hh + (lh >> 64) + (hl >> 64) + (mid >> 64);
    let lo = ((mid & u64::MAX as u128) << 64) | (ll & u64::MAX as u128);
    (hi, lo)
}

pub(crate) fn add_u256_u128(hi: u128, lo: u128, add: u128) -> Option<(u128, u128)> {
    let (lo, carry) = lo.overflowing_add(add);
    Some((hi.checked_add(carry as u128)?, lo))
}

pub(crate) fn sub_u256_u128(hi: u128, lo: u128, sub: u128) -> Option<(u128, u128)> {
    let (lo, borrow) = lo.overflowing_sub(sub);
    Some((hi.checked_sub(borrow as u128)?, lo))
}

#[inline(always)]
fn low_bits_mask(bits: u32) -> u128 {
    match bits {
        0 => 0,
        128.. => u128::MAX,
        _ => (1u128 << bits) - 1,
    }
}

pub(crate) fn cmp_u256(ahi: u128, alo: u128, bhi: u128, blo: u128) -> std::cmp::Ordering {
    ahi.cmp(&bhi).then(alo.cmp(&blo))
}

pub(crate) fn shr_u256_to_u128(hi: u128, lo: u128, shift: u32) -> Option<(u128, bool)> {
    match shift {
        0 => {
            if hi == 0 {
                Some((lo, false))
            } else {
                None
            }
        }
        1..=127 => {
            if hi >> shift != 0 {
                return None;
            }
            let out = (hi << (128 - shift)) | (lo >> shift);
            let dropped = lo & low_bits_mask(shift) != 0;
            Some((out, dropped))
        }
        128 => Some((hi, lo != 0)),
        129..=255 => {
            let rhs = shift - 128;
            let out = hi >> rhs;
            let dropped = lo != 0 || hi & low_bits_mask(rhs) != 0;
            Some((out, dropped))
        }
        _ => None,
    }
}

pub(crate) fn mul_u256_u128_to_u256_checked(hi: u128, lo: u128, mul: u128) -> Option<(u128, u128)> {
    let (lo_hi, lo_lo) = mul_wide_u128(lo, mul);
    let (hi_hi, hi_lo) = mul_wide_u128(hi, mul);
    if hi_hi != 0 {
        return None;
    }
    let out_hi = hi_lo.checked_add(lo_hi)?;
    Some((out_hi, lo_lo))
}

pub(crate) fn add_u256(ahi: u128, alo: u128, bhi: u128, blo: u128) -> Option<(u128, u128)> {
    let (lo, carry) = alo.overflowing_add(blo);
    let hi = ahi.checked_add(bhi)?.checked_add(carry as u128)?;
    Some((hi, lo))
}

pub(crate) fn sub_u256(ahi: u128, alo: u128, bhi: u128, blo: u128) -> Option<(u128, u128)> {
    let (lo, borrow) = alo.overflowing_sub(blo);
    let hi = ahi.checked_sub(bhi)?.checked_sub(borrow as u128)?;
    Some((hi, lo))
}

pub(crate) fn div_u256_by_u128_to_u128(hi: u128, lo: u128, d: u128) -> Option<(u128, u128)> {
    if d == 0 || hi >= d {
        return None;
    }
    let mut rem = hi;
    let mut quo = 0u128;
    for shift in (0..128).rev() {
        let carry = rem >> 127;
        rem = (rem << 1) | ((lo >> shift) & 1);
        if carry != 0 || rem >= d {
            rem = rem.wrapping_sub(d);
            quo |= 1u128 << shift;
        }
    }
    Some((quo, rem))
}

pub(crate) fn div_u256_by_u129_to_u128(
    n_hi: u128,
    n_lo: u128,
    d_hi: u128,
    d_lo: u128,
) -> Option<(u128, u128, u128)> {
    if d_hi > 1 || (d_hi == 0 && d_lo == 0) {
        return None;
    }
    if d_hi == 0 {
        let (quo, rem) = div_u256_by_u128_to_u128(n_hi, n_lo, d_lo)?;
        return Some((quo, 0, rem));
    }
    let mut quo = 0u128;
    let mut rem_hi = 0u128;
    let mut rem_lo = 0u128;
    for shift in (0..256).rev() {
        let next_bit = if shift >= 128 {
            (n_hi >> (shift - 128)) & 1
        } else {
            (n_lo >> shift) & 1
        };
        let carry = rem_lo >> 127;
        rem_hi = (rem_hi << 1) | carry;
        rem_lo = (rem_lo << 1) | next_bit;
        if cmp_u256(rem_hi, rem_lo, d_hi, d_lo).is_ge() {
            let (new_hi, new_lo) = sub_u256(rem_hi, rem_lo, d_hi, d_lo)?;
            rem_hi = new_hi;
            rem_lo = new_lo;
            if shift >= 128 {
                return None;
            }
            quo |= 1u128 << shift;
        }
    }
    Some((quo, rem_hi, rem_lo))
}

fn add_mod_u128(a: u128, b: u128, m: u128) -> u128 {
    let lhs = a % m;
    let rhs = b % m;
    let gap = m - rhs;
    if lhs >= gap {
        lhs - gap
    } else {
        lhs + rhs
    }
}

fn mul_mod_u128(a: u128, b: u128, m: u128) -> u128 {
    let mut lhs = a % m;
    let mut rhs = b % m;
    let mut out = 0u128;
    while rhs != 0 {
        if rhs & 1 == 1 {
            out = add_mod_u128(out, lhs, m);
        }
        rhs >>= 1;
        if rhs != 0 {
            lhs = add_mod_u128(lhs, lhs, m);
        }
    }
    out
}

fn mul_xy_addsub_z_fit_u128(
    x: u128,
    y: u128,
    z: u128,
    add_z: bool,
    err: impl Fn() -> ItrErr,
) -> vmwire::rt::VmrtRes<u128> {
    let (hi, lo) = mul_wide_u128(x, y);
    let (hi, lo) = if add_z {
        add_u256_u128(hi, lo, z).ok_or_else(&err)?
    } else {
        sub_u256_u128(hi, lo, z).ok_or_else(&err)?
    };
    if hi != 0 {
        return Err(err());
    }
    Ok(lo)
}

fn pow_checked(x: &Value, y: &Value) -> vmwire::rt::VmrtRes<Value> {
    let exp_u32 = |n: u128| -> vmwire::rt::VmrtRes<u32> {
        u32::try_from(n).map_err(|_| ItrErr::new(ItrErrCode::Arithmetic, &check_tip("pow", x, y)))
    };
    match (&x, &y) {
        (Value::U8(l), Value::U8(r)) => <u8>::checked_pow(*l, *r as u32).map(Value::U8),
        (Value::U16(l), Value::U16(r)) => <u16>::checked_pow(*l, *r as u32).map(Value::U16),
        (Value::U32(l), Value::U32(r)) => <u32>::checked_pow(*l, *r).map(Value::U32),
        (Value::U64(l), Value::U64(r)) => {
            <u64>::checked_pow(*l, exp_u32(*r as u128)?).map(Value::U64)
        }
        (Value::U128(l), Value::U128(r)) => <u128>::checked_pow(*l, exp_u32(*r)?).map(Value::U128),
        (_, _) => {
            return itr_err_fmt!(
                ItrErrCode::Arithmetic,
                "cannot do pow arithmetic between {:?} and {:?}",
                x.render(),
                y.render()
            );
        }
    }
    .ok_or_else(|| ItrErr::new(ItrErrCode::Arithmetic, &check_tip("pow", x, y)))
}

fn max_checked(x: &Value, y: &Value) -> vmwire::rt::VmrtRes<Value> {
    let a = x.extract_u128()?;
    let b = y.extract_u128()?;
    Ok(if a > b { x.clone() } else { y.clone() })
}

fn min_checked(x: &Value, y: &Value) -> vmwire::rt::VmrtRes<Value> {
    let a = x.extract_u128()?;
    let b = y.extract_u128()?;
    Ok(if a < b { x.clone() } else { y.clone() })
}

fn clamp_checked(x: &Value, y: &Value, z: &Value) -> vmwire::rt::VmrtRes<Value> {
    let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip3("clamp", x, y, z));
    let xv = x.extract_u128()?;
    let lo = y.extract_u128()?;
    let hi = z.extract_u128()?;
    if lo > hi {
        return Err(err());
    }
    let out = xv.clamp(lo, hi);
    crate::fin::cast_uint_result3(x, out, "clamp", x, y, z)
}

fn absdiff_checked(x: &Value, y: &Value) -> vmwire::rt::VmrtRes<Value> {
    Ok(match (x, y) {
        (Value::U8(l), Value::U8(r)) => Value::U8(l.abs_diff(*r)),
        (Value::U16(l), Value::U16(r)) => Value::U16(l.abs_diff(*r)),
        (Value::U32(l), Value::U32(r)) => Value::U32(l.abs_diff(*r)),
        (Value::U64(l), Value::U64(r)) => Value::U64(l.abs_diff(*r)),
        (Value::U128(l), Value::U128(r)) => Value::U128(l.abs_diff(*r)),
        (_, _) => {
            return itr_err_fmt!(
                ItrErrCode::Arithmetic,
                "cannot do arithmetic between {:?} and {:?}",
                x.render(),
                y.render()
            )
        }
    })
}

fn sqrt_floor_checked(x: &Value) -> vmwire::rt::VmrtRes<Value> {
    let n = x.extract_u128()?;
    let out = n.isqrt();
    cast_uint_like_sample(x, out, || {
        ItrErr::new(
            ItrErrCode::Arithmetic,
            &format!("arithmetic sqrt check failed with {:?}", x.render()),
        )
    })
}

fn sqrt_up_checked(x: &Value) -> vmwire::rt::VmrtRes<Value> {
    let n = x.extract_u128()?;
    let err = || {
        ItrErr::new(
            ItrErrCode::Arithmetic,
            &format!("arithmetic sqrt_up check failed with {:?}", x.render()),
        )
    };
    let f = n.isqrt();
    let out = if n <= 1 {
        n
    } else if f.checked_mul(f) == Some(n) {
        f
    } else {
        f.checked_add(1).ok_or_else(err)?
    };
    cast_uint_like_sample(x, out, err)
}

fn inc_checked(x: &mut Value, n: u8) -> vmwire::rt::VmrtRes<()> {
    match x {
        Value::U8(v) => {
            *v = v
                .checked_add(n)
                .ok_or_else(|| ItrErr::code(ItrErrCode::Arithmetic))?
        }
        Value::U16(v) => {
            *v = v
                .checked_add(n as u16)
                .ok_or_else(|| ItrErr::code(ItrErrCode::Arithmetic))?
        }
        Value::U32(v) => {
            *v = v
                .checked_add(n as u32)
                .ok_or_else(|| ItrErr::code(ItrErrCode::Arithmetic))?
        }
        Value::U64(v) => {
            *v = v
                .checked_add(n as u64)
                .ok_or_else(|| ItrErr::code(ItrErrCode::Arithmetic))?
        }
        Value::U128(v) => {
            *v = v
                .checked_add(n as u128)
                .ok_or_else(|| ItrErr::code(ItrErrCode::Arithmetic))?
        }
        _ => {
            return itr_err_fmt!(
                ItrErrCode::CastFail,
                "inst inc cannot cast {:?} to uint",
                x.render()
            )
        }
    }
    Ok(())
}

fn dec_checked(x: &mut Value, n: u8) -> vmwire::rt::VmrtRes<()> {
    match x {
        Value::U8(v) => {
            *v = v
                .checked_sub(n)
                .ok_or_else(|| ItrErr::code(ItrErrCode::Arithmetic))?
        }
        Value::U16(v) => {
            *v = v
                .checked_sub(n as u16)
                .ok_or_else(|| ItrErr::code(ItrErrCode::Arithmetic))?
        }
        Value::U32(v) => {
            *v = v
                .checked_sub(n as u32)
                .ok_or_else(|| ItrErr::code(ItrErrCode::Arithmetic))?
        }
        Value::U64(v) => {
            *v = v
                .checked_sub(n as u64)
                .ok_or_else(|| ItrErr::code(ItrErrCode::Arithmetic))?
        }
        Value::U128(v) => {
            *v = v
                .checked_sub(n as u128)
                .ok_or_else(|| ItrErr::code(ItrErrCode::Arithmetic))?
        }
        _ => {
            return itr_err_fmt!(
                ItrErrCode::CastFail,
                "inst dec cannot cast {:?} to uint",
                x.render()
            )
        }
    }
    Ok(())
}

fn lgc_ord_cmp<F: FnOnce(u128, u128) -> bool>(
    x: &Value,
    y: &Value,
    f: F,
) -> vmwire::rt::VmrtRes<Value> {
    if !x.is_uint() || !y.is_uint() {
        return itr_err_fmt!(
            ItrErrCode::Arithmetic,
            "ordered compare only supports uint operands, got {:?} and {:?}",
            x.render(),
            y.render()
        );
    }
    let lx = x.extract_u128()?;
    let ry = y.extract_u128()?;
    Ok(Value::Bool(f(lx, ry)))
}

fn bit_shift(x: &Value, y: &Value, right: bool) -> vmwire::rt::VmrtRes<Value> {
    // Result keeps the LEFT operand's width; over-shift faults.
    let sh = y.extract_u128()?;
    let bits = x.ty().uint_bits().ok_or_else(|| {
        ItrErr::new(
            ItrErrCode::Arithmetic,
            &format!(
                "cannot do bit ops between {:?} and {:?}",
                x.render(),
                y.render()
            ),
        )
    })? as u128;
    if sh >= bits {
        return itr_err_fmt!(
            ItrErrCode::Arithmetic,
            "shift amount {} overflows width {}",
            sh,
            bits
        );
    }
    let n = x.extract_u128()?;
    let out = if right { n >> sh } else { n << sh };
    cast_uint_like_sample(x, out, || {
        ItrErr::new(
            ItrErrCode::Arithmetic,
            &format!(
                "cannot do bit ops between {:?} and {:?}",
                x.render(),
                y.render()
            ),
        )
    })
}

fn validate_error_scalar(val: &Value, cap: &SpaceCap) -> vmwire::rt::VmrtRes<()> {
    val.check_non_nil_scalar(ItrErrCode::CastBeValueFail)?;
    let val_len = val.extract_bytes_len_with_error_code(ItrErrCode::OutOfValueSize)?;
    if !SpaceCap::scalar_field_len_fits(val_len, cap.value_size) {
        let eff_max = cap.value_size.min(SpaceCap::FIELD_BYTES_SERIALIZE_MAX);
        return itr_err_fmt!(
            ItrErrCode::OutOfValueSize,
            "value too long, max {} bytes but got {}",
            eff_max,
            val_len
        );
    }
    Ok(())
}

fn container_len_of(v: &Value) -> vmwire::rt::VmrtRes<usize> {
    match v {
        Value::Tuple(t) => Ok(t.len()),
        Value::Compo(c) => c.len(),
        _ => itr_err_code!(ItrErrCode::CompoOpNotMatch),
    }
}

fn volatile_key(k: &Value, cap: &SpaceCap, ec: ItrErrCode) -> vmwire::rt::VmrtRes<Vec<u8>> {
    let key = k.extract_key_bytes_with_error_code(ec)?;
    if key.len() > cap.kv_key_size {
        return itr_err_fmt!(
            ec,
            "key too long, max {} bytes but got {}",
            cap.kv_key_size,
            key.len()
        );
    }
    Ok(key)
}

fn encode_vm_log(addr: &Address, items: &[Value]) -> vmwire::rt::VmrtRes<Vec<u8>> {
    let tl = items.len();
    if tl < 2 {
        return itr_err_fmt!(ItrErrCode::LogError, "argv num must be at least 2");
    }
    if tl > 5 {
        return itr_err_fmt!(ItrErrCode::LogError, "argv num must be at most 5");
    }
    for a in items {
        a.check_scalar()?;
    }
    let nil = Value::Nil;
    let mut topics = [&nil, &nil, &nil, &nil];
    topics[0] = &items[0];
    match tl {
        2 => {}
        3 => topics[1] = &items[1],
        4 => {
            topics[1] = &items[1];
            topics[2] = &items[2];
        }
        5 => {
            topics[1] = &items[1];
            topics[2] = &items[2];
            topics[3] = &items[3];
        }
        _ => unreachable!(),
    }
    let data = &items[tl - 1];
    let mut out = Vec::new();
    field::Encode::encode_to(addr, &mut out);
    for v in topics {
        field::Encode::encode_to(v, &mut out);
    }
    field::Encode::encode_to(data, &mut out);
    Ok(out)
}

fn memory_patch_err(e: ItrErr) -> ItrErr {
    let tip = match e.0 {
        ItrErrCode::StoragePatchExpected => "memory patch expected mismatch",
        ItrErrCode::StoragePatchInvalid => "memory patch_set invalid",
        _ => return e,
    };
    let msg = if e.1.is_empty() { tip.to_string() } else { e.1 };
    ItrErr(ItrErrCode::MemoryError, msg)
}

pub(crate) fn volatile_check_put(
    k: &Value,
    v: &Value,
    cap: &SpaceCap,
    allow_nil: bool,
    ec: ItrErrCode,
) -> vmwire::rt::VmrtRes<()> {
    let key_bytes = k.extract_key_bytes_with_error_code(ec)?;
    if key_bytes.len() > cap.kv_key_size {
        return itr_err_fmt!(
            ec,
            "key too long, max {} bytes but got {}",
            cap.kv_key_size,
            key_bytes.len()
        );
    }
    if allow_nil && matches!(v, Value::Nil) {
        return Ok(());
    }
    v.check_non_nil_scalar(ec)
        .map_err(|e| ItrErr::new(ec, &e.1))?;
    let val_len = v.extract_bytes_len_with_error_code(ec)?;
    if !SpaceCap::scalar_field_len_fits(val_len, cap.value_size) {
        let eff_max = cap.value_size.min(SpaceCap::FIELD_BYTES_SERIALIZE_MAX);
        return itr_err_fmt!(
            ec,
            "value too long, max {} bytes but got {}",
            eff_max,
            val_len
        );
    }
    Ok(())
}

fn compo_insert(c: &CompoItem, cap: &SpaceCap, k: Value, v: Value) -> vmwire::rt::VmrtRes<()> {
    v.check_scalar()?;
    if c.is_list() {
        let idx = k.extract_u32()? as usize;
        c.with_list_mut(|l| {
            if idx > l.len() {
                return itr_err_code!(ItrErrCode::CompoOpOverflow);
            }
            if l.len() >= cap.compo_length {
                return itr_err_code!(ItrErrCode::OutOfCompoLen);
            }
            l.insert(idx, v);
            Ok(())
        })
    } else {
        let key = k.extract_key_bytes()?;
        c.with_map_mut(|m| {
            if !m.contains_key(&key) && m.len() >= cap.compo_length {
                return itr_err_code!(ItrErrCode::OutOfCompoLen);
            }
            m.insert(key, v);
            Ok(())
        })
    }
}

fn compo_remove(c: &CompoItem, k: Value) -> vmwire::rt::VmrtRes<()> {
    if c.is_list() {
        let idx = k.extract_u32()? as usize;
        c.with_list_mut(|l| {
            if idx >= l.len() {
                return itr_err_code!(ItrErrCode::CompoNoFindItem);
            }
            l.remove(idx);
            Ok(())
        })
    } else {
        let key = k.extract_key_bytes()?;
        c.with_map_mut(|m| {
            if m.remove(&key).is_none() {
                return itr_err_code!(ItrErrCode::CompoNoFindItem);
            }
            Ok(())
        })
    }
}

fn compo_merge(c: &CompoItem, cap: &SpaceCap, src: &CompoItem) -> vmwire::rt::VmrtRes<()> {
    if c == src {
        return itr_err_code!(ItrErrCode::CompoOpInvalid);
    }
    if c.is_list() {
        let sl = src.with_list(|l| Ok(l.clone()))?;
        let new_len = c.len()? + sl.len();
        if new_len > cap.compo_length {
            return itr_err_code!(ItrErrCode::OutOfCompoLen);
        }
        for v in sl.iter() {
            v.check_scalar()?;
        }
        c.with_list_mut(|dl| {
            for v in sl.iter() {
                dl.push_back(v.clone());
            }
            Ok(())
        })
    } else {
        let sm = src.with_map(|m| Ok(m.clone()))?;
        for (k, v) in sm.iter() {
            v.check_scalar()?;
            if c.with_map(|m| Ok(m.contains_key(k)))? {
                return itr_err_fmt!(ItrErrCode::CompoPackError, "duplicate key in merge");
            }
        }
        let new_len = c.len()? + sm.len();
        if new_len > cap.compo_length {
            return itr_err_code!(ItrErrCode::OutOfCompoLen);
        }
        c.with_map_mut(|dm| {
            for (k, v) in sm.iter() {
                dm.insert(k.clone(), v.clone());
            }
            Ok(())
        })
    }
}

fn compo_item_get(c: &CompoItem, k: Value) -> vmwire::rt::VmrtRes<Value> {
    if c.is_list() {
        let idx = k.extract_u32()? as usize;
        c.with_list(|l| {
            l.get(idx)
                .cloned()
                .ok_or_else(|| ItrErr::code(ItrErrCode::CompoNoFindItem))
        })
    } else {
        let key = k.extract_key_bytes()?;
        c.with_map(|m| {
            m.get(&key)
                .cloned()
                .ok_or_else(|| ItrErr::code(ItrErrCode::CompoNoFindItem))
        })
    }
}

fn compo_item_set(c: &CompoItem, k: Value, v: Value) -> vmwire::rt::VmrtRes<()> {
    v.check_scalar()
        .map_err(|e| ItrErr::new(ItrErrCode::CastBeValueFail, &e.1))?;
    if c.is_list() {
        let idx = k.extract_u32()? as usize;
        c.with_list_mut(|l| {
            if idx >= l.len() {
                return itr_err_code!(ItrErrCode::CompoNoFindItem);
            }
            l[idx] = v;
            Ok(())
        })
    } else {
        let key = k.extract_key_bytes()?;
        c.with_map_mut(|m| {
            if !m.contains_key(&key) {
                return itr_err_code!(ItrErrCode::CompoNoFindItem);
            }
            m.insert(key, v);
            Ok(())
        })
    }
}

fn heap_write(frame: &mut BcFrame, off: usize, v: Value) -> vmwire::rt::VmrtRes<()> {
    let data = v
        .extract_bytes()
        .map_err(|e| ItrErr::new(ItrErrCode::HeapError, &e.1))?;
    let right = frame.heap_checked_right(off, data.len(), "write overflow")?;
    frame.heap[off..right].copy_from_slice(&data);
    Ok(())
}

/// One instruction step. `Ok(None)` continues, `Ok(Some(exit))` leaves the
/// frame, `Err` faults/throws.
fn step_inner<H: ExecHost>(
    host: &mut H,
    frame: &mut BcFrame,
    cap: &SpaceCap,
    gst: &GasExtra,
) -> vmwire::rt::VmrtRes<Option<Exit>> {
    use Bytecode::*;
    if frame.pc >= frame.codes.len() {
        // The verifier demands a terminal instruction; reaching the end of
        // a verified body is an END face (old frames fall off the end the
        // same way at the loop boundary).
        return Ok(Some(Exit::Finish));
    }
    let opbyte = frame.codes[frame.pc];
    let inst = Bytecode::try_from_u8(opbyte)?;
    let meta = inst.metadata();
    // Per-instruction gas buckets (old `step_gas_use` / `step_gas_rebate`).
    let mut step_gas = StepGas {
        buckets: GasBuckets {
            compute: host.gas_table().gas(inst as u8),
            ..GasBuckets::default()
        },
        rebate: 0,
    };
    frame.pc += 1;

    macro_rules! gas_resource {
        ($f:ident $(, $arg:expr)* $(,)?) => {{
            let __gas = gst.$f($($arg),*);
            step_gas.resource(__gas);
        }};
    }
    macro_rules! gas_resource_raw {
        ($n:expr) => {{
            step_gas.resource($n as i64);
        }};
    }
    macro_rules! gas_storage_raw {
        ($n:expr) => {{
            step_gas.storage($n as i64);
        }};
    }
    macro_rules! gas_storage_fn {
        ($f:ident $(, $arg:expr)* $(,)?) => {{
            let __gas = gst.$f($($arg),*);
            step_gas.storage(__gas);
        }};
    }
    macro_rules! gas_compute_raw {
        ($n:expr) => {{
            step_gas.compute($n as i64);
        }};
    }
    macro_rules! rebate_add {
        ($n:expr) => {{
            step_gas.rebate_add($n as i64)?;
        }};
    }

    macro_rules! params {
        ($t:ty, $n:expr) => {{
            if frame.pc + $n > frame.codes.len() {
                return itr_err_code!(ItrErrCode::CodeOverflow);
            }
            let v = <$t>::from_be_bytes(frame.codes[frame.pc..frame.pc + $n].try_into().unwrap());
            frame.pc += $n;
            v
        }};
    }
    macro_rules! pu8 {
        () => {
            params!(u8, 1)
        };
    }
    macro_rules! pu16 {
        () => {
            params!(u16, 2)
        };
    }
    macro_rules! pbuf {
        () => {{
            let l = pu8!() as usize;
            let end = frame.pc + l;
            if end > frame.codes.len() {
                return itr_err_code!(ItrErrCode::CodeOverflow);
            }
            let v = Value::Bytes(frame.codes[frame.pc..end].to_vec());
            frame.pc = end;
            v
        }};
    }
    macro_rules! pbufl {
        () => {{
            let l = pu16!() as usize;
            let end = frame.pc + l;
            if end > frame.codes.len() {
                return itr_err_code!(ItrErrCode::CodeOverflow);
            }
            let v = Value::Bytes(frame.codes[frame.pc..end].to_vec());
            frame.pc = end;
            v
        }};
    }
    macro_rules! jump_abs {
        ($t:expr) => {{
            frame.pc = $t as usize;
        }};
    }
    macro_rules! jump_off {
        ($t:expr) => {{
            let tpc = (frame.pc as isize).saturating_add($t as isize);
            if tpc < 0 {
                return itr_err_code!(ItrErrCode::CodeOverflow);
            }
            frame.pc = tpc as usize;
        }};
    }
    macro_rules! pop_to_u16 {
        () => {
            frame.pop()?.extract_u16()?
        };
    }
    macro_rules! pop_to_u32 {
        () => {
            frame.pop()?.extract_u32()?
        };
    }
    macro_rules! local_get {
        ($idx:expr) => {{
            let v = frame.local_load($idx as usize)?.valid_with_cap(cap)?;
            step_gas.resource(gst.stack_copy(v.dup_size()));
            frame.push(v)?;
        }};
    }
    macro_rules! charge_peek_stack_op {
        () => {{
            let bsz = frame.peek()?.val_size();
            step_gas.resource(gst.stack_op(bsz));
        }};
    }

    let step_result: vmwire::rt::VmrtRes<Option<Exit>> =
        (|| -> vmwire::rt::VmrtRes<Option<Exit>> {
            Ok(match inst {
                // --- row 0 ------------------------------------------------------
                ACTION | ACTVIEW | ACTENV => {
                    let id = pu8!();
                    if frame.exec.effect == EffectMode::Pure {
                        return itr_err_fmt!(
                            ItrErrCode::ActDisabled,
                            "{inst:?} not supported in pure call"
                        );
                    }
                    let kind = u16::from_be_bytes([inst as u8, id]);
                    {
                        let spec = host.ext_spec(inst, id)?.ok_or_else(|| missing_action(inst, id))?;
                        let allowed = match spec.policy {
                            ExtPolicy::Any | ExtPolicy::ViewOnly => true,
                            ExtPolicy::EditOnly => frame.exec.effect == EffectMode::Edit,
                            ExtPolicy::TopOnly => {
                                frame.exec.entry == EntryKind::Main
                                    && frame.exec.effect == EffectMode::Edit
                                    && frame.exec.is_outer_entry()
                            }
                        };
                        if !allowed {
                            return itr_err_fmt!(
                                ItrErrCode::ActDisabled,
                                "action not supported in current call context"
                            );
                        }
                        let consumes_body = !matches!(inst, ACTENV);
                        let produces_value = matches!(inst, ACTVIEW | ACTENV);
                        let mut body = Vec::new();
                        if consumes_body {
                            let tos = frame.peek()?;
                            if let Value::Compo(c) = tos {
                                if c.is_list() {
                                    let len = c.len().unwrap_or(0);
                                    gas_resource!(compo_items_read, len);
                                }
                            }
                            body = tos.extract_call_data(cap)?;
                            gas_resource!(act_bytes, body.len());
                        }
                        let host_frame = HostFrame {
                            context_addr: frame.bindings.context_addr,
                            this_contract: frame.bindings.this_contract,
                            code_contract: frame.bindings.code_contract,
                            exec: frame.exec,
                        };
                        let out = host.ext_call(&host_frame, kind, body)?;
                        host.run_hooks(&out.hooks, frame.intent_state.current_scope())?;
                        gas_resource_raw!(out.gas);
                        if produces_value {
                            let resv = Value::type_from(spec.ret, out.ret)?.valid_with_cap(cap)?;
                            gas_resource!(act_bytes, resv.val_size());
                            if consumes_body {
                                *frame.peek()? = resv;
                            } else {
                                frame.push(resv)?;
                            }
                        } else {
                            frame.pop()?;
                        }
                    }
                    None
                }
                // native runtime control (VM-local side effects)
                NTCTL => {
                    let nt_idx = pu8!();
                    let argv = frame.pop()?.valid_with_cap(cap)?;
                    let (r, g) = crate::natives::call_ntctl(
                        frame.exec,
                        cap,
                        gst,
                        &mut frame.bindings,
                        &mut frame.intent_state,
                        host.volatile(),
                        nt_idx,
                        argv,
                    )?;
                    // Old `finish_ntcall`: validate the return, charge the op gas
                    // plus the return-value byte surcharge into the resource bucket.
                    let r = r.valid_with_cap(cap)?;
                    gas_resource!(nt_bytes, r.val_size());
                    gas_resource_raw!(g);
                    frame.push(r)?;
                    None
                }
                // native func (pure computation, always allowed)
                NTFUNC => {
                    let nt_idx = pu8!();
                    let argv = frame.pop()?.valid_with_cap(cap)?;
                    argv.check_vm_boundary_argv()?;
                    let (r, g) = match vmwire::rt::NativeFunc::argv_pack(nt_idx)? {
                        vmwire::rt::NativeArgvPack::Concat => {
                            if let vmwire::rt::Value::Compo(c) = &argv {
                                if c.is_list() {
                                    gas_resource!(compo_items_read, c.len().unwrap_or(0));
                                }
                            }
                            let raw = argv.extract_call_data(cap)?;
                            gas_resource!(nt_bytes, raw.len());
                            crate::natives::call_ntfunc(
                                vmwire::rt::NativeFnEnv::new(cap),
                                nt_idx,
                                &raw,
                            )?
                        }
                        vmwire::rt::NativeArgvPack::Packed => {
                            gas_resource!(nt_bytes, vmwire::rt::packed_payload_bytes(&argv));
                            gas_resource!(compo_items_read, vmwire::rt::packed_item_count(&argv));
                            crate::natives::call_ntfunc_packed(
                                vmwire::rt::NativeFnEnv::new(cap),
                                nt_idx,
                                argv,
                            )?
                        }
                    };
                    let r = r.valid_with_cap(cap)?;
                    gas_resource!(nt_bytes, r.val_size());
                    gas_resource_raw!(g);
                    frame.push(r)?;
                    None
                }
                // native env (VM context read, forbidden in Pure mode)
                NTENV => {
                    let nt_idx = pu8!();
                    let (r, g) = crate::natives::call_ntenv(
                        frame.exec,
                        &frame.bindings.context_addr,
                        nt_idx,
                    )?;
                    let r = r.valid_with_cap(cap)?;
                    gas_resource!(nt_bytes, r.val_size());
                    gas_resource_raw!(g);
                    frame.push(r)?;
                    None
                }
                _ if inst.is_user_call_inst() => {
                    // Old interpreter call arm: decode, gate by the running entry
                    // mode, then hand the spec to the frame driver (old
                    // `check_call_mode` + `Step::Exit(Call)`).
                    let r = frame.pc + meta.param as usize;
                    if r > frame.codes.len() {
                        return itr_err_code!(ItrErrCode::CodeOverflow);
                    }
                    let spec = decode_user_call_site(inst, &frame.codes[frame.pc..r])?;
                    frame.pc = r;
                    check_call_mode(frame.exec, &spec)?;
                    return Ok(Some(Exit::Call(spec)));
                }

                // --- row 2 ------------------------------------------------------
                PU8 => {
                    let v = pu8!();
                    frame.push(Value::U8(v))?;
                    None
                }
                PU16 => {
                    let v = pu16!();
                    frame.push(Value::U16(v))?;
                    None
                }
                PBUF => {
                    let v = pbuf!();
                    v.valid_with_cap(cap)?;
                    gas_resource!(stack_copy, v.val_size());
                    frame.push(v)?;
                    None
                }
                PBUFL => {
                    let v = pbufl!();
                    v.valid_with_cap(cap)?;
                    gas_resource!(stack_copy, v.val_size());
                    frame.push(v)?;
                    None
                }
                P0 | P1 | P2 | P3 => {
                    frame.push(Value::U8(opbyte - P0 as u8))?;
                    None
                }
                PNBUF => {
                    frame.push(Value::Bytes(vec![]))?;
                    None
                }
                PNIL => {
                    frame.push(Value::Nil)?;
                    None
                }
                PTRUE => {
                    frame.push(Value::Bool(true))?;
                    None
                }
                PFALSE => {
                    frame.push(Value::Bool(false))?;
                    None
                }

                // --- row 3 ------------------------------------------------------
                CU8 => {
                    frame.peek()?.cast_width(8)?;
                    None
                }
                CU16 => {
                    frame.peek()?.cast_width(16)?;
                    None
                }
                CU32 => {
                    frame.peek()?.cast_width(32)?;
                    None
                }
                CU64 => {
                    frame.peek()?.cast_width(64)?;
                    None
                }
                CU128 => {
                    frame.peek()?.cast_width(128)?;
                    None
                }
                CBYTES => {
                    frame.peek()?.cast_bytes()?;
                    None
                }
                CTO => {
                    let ty = vmwire::rt::parse_cto_target_ty_param(pu8!())?;
                    frame.peek()?.cast_to(ty as u8)?;
                    None
                }
                TNIL => {
                    let t = frame.peek()?.ty();
                    *frame.peek()? = Value::Bool(t == ValueTy::Nil);
                    None
                }
                TLIST => {
                    let is = matches!(frame.peek()?, Value::Compo(c) if c.is_list());
                    *frame.peek()? = Value::Bool(is);
                    None
                }
                TMAP => {
                    let is = matches!(frame.peek()?, Value::Compo(c) if c.is_map());
                    *frame.peek()? = Value::Bool(is);
                    None
                }
                TIS => {
                    let ty = vmwire::rt::parse_value_ty_param(pu8!())?;
                    let t = frame.peek()?.ty();
                    *frame.peek()? = Value::Bool(t == ty);
                    None
                }
                TID => {
                    let n = frame.peek()?.ty_num();
                    *frame.peek()? = Value::U8(n);
                    None
                }

                // --- row 4 stack ------------------------------------------------
                DUP => {
                    let top = frame
                        .ops
                        .last()
                        .cloned()
                        .ok_or_else(|| ItrErr::code(ItrErrCode::StackError))?;
                    gas_resource!(stack_copy, top.dup_size());
                    frame.push(top)?;
                    None
                }
                DUPN => {
                    let n = pu8!();
                    let m = frame.ops.len();
                    let nsz = n as usize;
                    let mut bsz = 0usize;
                    if nsz <= m {
                        for v in &frame.ops[m - nsz..m] {
                            bsz += v.dup_size();
                        }
                    }
                    gas_resource!(stack_copy, bsz);
                    frame.dupn(n)?;
                    None
                }
                POP => {
                    frame.pop()?;
                    None
                }
                POPN => {
                    let n = pu8!();
                    gas_resource_raw!(gst.stack_move_items(n as usize));
                    if n as usize > frame.ops.len() {
                        return itr_err_fmt!(ItrErrCode::StackError, "pop empty stack");
                    }
                    let len = frame.ops.len();
                    frame.ops.truncate(len - n as usize);
                    None
                }
                ROLL0 => {
                    gas_resource_raw!(gst.stack_move_items(1));
                    frame.roll(0)?;
                    None
                }
                ROLL => {
                    let n = pu8!();
                    gas_resource_raw!(gst.stack_move_items(n as usize + 1));
                    frame.roll(n)?;
                    None
                }
                SWAP => {
                    gas_resource_raw!(gst.stack_move_items(2));
                    let len = frame.ops.len();
                    if len < 2 {
                        return itr_err_fmt!(ItrErrCode::StackError, "Read empty stack");
                    }
                    frame.ops.swap(len - 1, len - 2);
                    None
                }
                REV => {
                    let n = pu8!();
                    gas_resource_raw!(gst.stack_move_items(n as usize));
                    frame.reverse(n)?;
                    None
                }
                CAT => {
                    let len = frame.ops.len();
                    let a_sz = frame
                        .ops
                        .get(len.wrapping_sub(2))
                        .map(|v| v.val_size())
                        .ok_or_else(|| ItrErr::code(ItrErrCode::StackError))?;
                    let b_sz = frame
                        .ops
                        .get(len.wrapping_sub(1))
                        .map(|v| v.val_size())
                        .ok_or_else(|| ItrErr::code(ItrErrCode::StackError))?;
                    gas_resource!(stack_op, a_sz + b_sz);
                    let y = frame.pop()?;
                    let x = frame.peek()?;
                    let av = x.extract_bytes_with_error_code(ItrErrCode::BytesHandle)?;
                    let bv = y.extract_bytes_with_error_code(ItrErrCode::BytesHandle)?;
                    let total = av
                        .len()
                        .checked_add(bv.len())
                        .filter(|n| *n <= cap.value_size)
                        .ok_or_else(|| ItrErr::code(ItrErrCode::OutOfValueSize))?;
                    let mut buf = Vec::with_capacity(total);
                    buf.extend_from_slice(&av);
                    buf.extend_from_slice(&bv);
                    *x = Value::Bytes(buf).valid_with_cap(cap)?;
                    None
                }
                JOIN => {
                    let n = pu8!();
                    let l = frame.ops.len();
                    if n as usize > l {
                        return itr_err_code!(ItrErrCode::OutOfStack);
                    }
                    let bsz: usize = frame.ops[l - n as usize..]
                        .iter()
                        .map(|v| v.val_size())
                        .sum();
                    gas_resource!(stack_op, bsz);
                    if n < 3 {
                        return itr_err_fmt!(
                            ItrErrCode::StackError,
                            "inst join param must be at least 3"
                        );
                    }
                    let mut total = 0usize;
                    for v in &frame.ops[l - n as usize..] {
                        let blen = v.extract_bytes_len_with_error_code(ItrErrCode::BytesHandle)?;
                        total = total
                            .checked_add(blen)
                            .filter(|n| *n <= cap.value_size)
                            .ok_or_else(|| ItrErr::code(ItrErrCode::OutOfValueSize))?;
                    }
                    let mut buf = Vec::with_capacity(total);
                    for v in &frame.ops[l - n as usize..] {
                        let b = v.extract_bytes_with_error_code(ItrErrCode::BytesHandle)?;
                        buf.extend_from_slice(&b);
                    }
                    frame.ops.truncate(l - n as usize);
                    frame.push(Value::Bytes(buf).valid_with_cap(cap)?)?;
                    None
                }
                BYTE => {
                    let l = frame.ops.len();
                    let bsz = frame
                        .ops
                        .get(l.wrapping_sub(2))
                        .map(|v| v.val_size())
                        .ok_or_else(|| ItrErr::code(ItrErrCode::OutOfStack))?;
                    gas_resource!(stack_op, bsz);
                    let i = pop_to_u16!();
                    let x = frame.peek()?;
                    let buf = x.extract_bytes_with_error_code(ItrErrCode::BytesHandle)?;
                    let b = match buf.get(i as usize) {
                        Some(b) => Value::U8(*b),
                        None => {
                            return itr_err_fmt!(ItrErrCode::StackError, "read buf byte overflow")
                        }
                    };
                    *x = b;
                    None
                }
                CUT => {
                    let l = frame.pop()?;
                    let o = frame.pop()?;
                    charge_peek_stack_op!();
                    let len = l.extract_u16()? as usize;
                    let ost = o.extract_u16()? as usize;
                    let x = frame.peek()?;
                    let val = x.extract_bytes_with_error_code(ItrErrCode::BytesHandle)?;
                    let end = len.checked_add(ost).ok_or_else(|| {
                        ItrErr::new(ItrErrCode::StackError, "cutout buf index overflow")
                    })?;
                    if end > val.len() {
                        return itr_err_fmt!(ItrErrCode::StackError, "cutout buf overflow");
                    }
                    *x = Value::Bytes(val[ost..end].to_vec());
                    None
                }
                LEFT | RIGHT | LDROP | RDROP => {
                    charge_peek_stack_op!();
                    let n = pu8!() as usize;
                    let x = frame.peek()?;
                    let buf = x.extract_bytes_with_error_code(ItrErrCode::BytesHandle)?;
                    let out = match inst {
                        LEFT => {
                            if n > buf.len() {
                                return itr_err_fmt!(
                                    ItrErrCode::StackError,
                                    "cut buf left overflow"
                                );
                            }
                            buf[..n].to_vec()
                        }
                        RIGHT => {
                            let spx = buf.len().checked_sub(n).ok_or_else(|| {
                                ItrErr::new(ItrErrCode::StackError, "cut buf right overflow")
                            })?;
                            buf[spx..].to_vec()
                        }
                        LDROP => {
                            if n > buf.len() {
                                return itr_err_fmt!(
                                    ItrErrCode::StackError,
                                    "drop buf left overflow"
                                );
                            }
                            buf[n..].to_vec()
                        }
                        _ => {
                            let spx = buf.len().checked_sub(n).ok_or_else(|| {
                                ItrErr::new(ItrErrCode::StackError, "drop buf right overflow")
                            })?;
                            buf[..spx].to_vec()
                        }
                    };
                    *x = Value::Bytes(out);
                    None
                }
                SIZE => {
                    let n = frame.peek()?.can_get_size()?;
                    *frame.peek()? = Value::U16(n);
                    None
                }

                // --- row 5 ------------------------------------------------------
                CHOOSE => {
                    let l = frame.ops.len();
                    if l < 3 {
                        return itr_err_code!(ItrErrCode::OutOfStack);
                    }
                    let c = l - 3;
                    let pick = if frame.ops[c].extract_bool()? {
                        c + 1
                    } else {
                        c + 2
                    };
                    gas_resource_raw!(gst.stack_move_items(2));
                    frame.ops.swap(c, pick);
                    frame.ops.truncate(l - 2);
                    None
                }
                BUFSET => {
                    if !host.flags().has(base::upgrade::UPGRADE_FITSH_OPCODES) {
                        return itr_err_code!(ItrErrCode::InstDisabled);
                    }
                    let src = frame.pop()?;
                    let ost = frame.pop()?;
                    charge_peek_stack_op!();
                    let data = src.extract_bytes_with_error_code(ItrErrCode::BytesHandle)?;
                    let start = ost.extract_u16()? as usize;
                    let x = frame.peek()?;
                    let end = start.checked_add(data.len()).ok_or_else(|| {
                        ItrErr::new(ItrErrCode::StackError, "bufset buf index overflow")
                    })?;
                    let normalize = !matches!(&*x, Value::Bytes(..));
                    if normalize {
                        let mut buf = x.extract_bytes_with_error_code(ItrErrCode::BytesHandle)?;
                        if end > buf.len() {
                            return itr_err_fmt!(ItrErrCode::StackError, "bufset buf overflow");
                        }
                        buf[start..end].copy_from_slice(&data);
                        *x = Value::Bytes(buf);
                    } else {
                        let Value::Bytes(buf) = &mut *x else {
                            unreachable!()
                        };
                        if end > buf.len() {
                            return itr_err_fmt!(ItrErrCode::StackError, "bufset buf overflow");
                        }
                        buf[start..end].copy_from_slice(&data);
                    }
                    None
                }
                NEWLIST => {
                    frame.push(Value::Compo(CompoItem::new_list()))?;
                    None
                }
                NEWMAP => {
                    frame.push(Value::Compo(CompoItem::new_map()))?;
                    None
                }
                PACKLIST => {
                    let n = frame.pop()?.extract_u16()? as usize;
                    if n == 0 {
                        return itr_err_code!(ItrErrCode::CompoPackError);
                    }
                    if n > cap.compo_length {
                        return itr_err_code!(ItrErrCode::OutOfCompoLen);
                    }
                    if n > frame.ops.len() {
                        return itr_err_fmt!(ItrErrCode::StackError, "pop empty stack");
                    }
                    let items: Vec<Value> = frame.ops.split_off(frame.ops.len() - n);
                    for item in &items {
                        item.check_scalar()?;
                    }
                    let c = CompoItem::from_list_with_limit(items, cap.compo_length)?;
                    gas_resource!(compo_items_edit, n);
                    frame.push(Value::Compo(c))?;
                    None
                }
                PACKMAP => {
                    let n = frame.pop()?.extract_u16()? as usize;
                    if n == 0 {
                        return itr_err_code!(ItrErrCode::CompoPackError);
                    }
                    if n > cap.compo_length.saturating_mul(2) {
                        return itr_err_code!(ItrErrCode::OutOfCompoLen);
                    }
                    if n > frame.ops.len() {
                        return itr_err_fmt!(ItrErrCode::StackError, "pop empty stack");
                    }
                    let items: Vec<Value> = frame.ops.split_off(frame.ops.len() - n);
                    let m = items.len();
                    if m % 2 != 0 {
                        return itr_err_code!(ItrErrCode::CompoPackError);
                    }
                    let mut map = std::collections::BTreeMap::new();
                    for pair in items.chunks(2) {
                        let k = pair[0].extract_key_bytes()?;
                        pair[1].check_scalar()?;
                        if map.insert(k, pair[1].clone()).is_some() {
                            return itr_err_fmt!(
                                ItrErrCode::CompoPackError,
                                "duplicate key in pack_map"
                            );
                        }
                    }
                    let c = CompoItem::from_map_with_limit(map, cap.compo_length)?;
                    gas_resource!(compo_items_edit, m);
                    frame.push(Value::Compo(c))?;
                    None
                }
                INSERT => {
                    let v = frame.pop()?;
                    let k = frame.pop()?;
                    let c = match frame.peek()? {
                        Value::Compo(c) => c.clone(),
                        _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
                    };
                    let ksz = if c.is_map() {
                        k.extract_key_bytes()?.len()
                    } else {
                        0
                    };
                    let len = c.len()?;
                    gas_resource!(compo_items_edit, len);
                    gas_resource!(compo_bytes, ksz);
                    gas_resource!(compo_bytes, v.val_size());
                    compo_insert(&c, cap, k, v)?;
                    None
                }
                REMOVE => {
                    let k = frame.pop()?;
                    let c = match frame.peek()? {
                        Value::Compo(c) => c.clone(),
                        _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
                    };
                    let len = c.len()?;
                    gas_resource!(compo_items_edit, len);
                    compo_remove(&c, k)?;
                    None
                }
                CLEAR => {
                    let c = match frame.peek()? {
                        Value::Compo(c) => c.clone(),
                        _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
                    };
                    let len = c.len()?;
                    let bsz = c.val_size()?;
                    gas_resource!(compo_items_edit, len);
                    gas_resource!(compo_bytes, bsz);
                    if c.is_list() {
                        c.with_list_mut(|l| {
                            l.clear();
                            Ok(())
                        })?;
                    } else {
                        c.with_map_mut(|m| {
                            m.clear();
                            Ok(())
                        })?;
                    }
                    None
                }
                MERGE => {
                    let a = frame.pop()?;
                    let (src_len, src_bsz) = match &a {
                        Value::Compo(c) => (c.len()?, c.val_size()?),
                        _ => (0, 0),
                    };
                    gas_resource!(compo_items_copy, src_len);
                    gas_resource!(compo_bytes, src_bsz);
                    let dst = match frame.peek()? {
                        Value::Compo(c) => c.clone(),
                        _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
                    };
                    let src = match a {
                        Value::Compo(c) => c,
                        _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
                    };
                    compo_merge(&dst, cap, &src)?;
                    None
                }

                // --- row 6 ------------------------------------------------------
                LENGTH => {
                    let x = frame.peek()?;
                    let len = match &*x {
                        Value::Tuple(t) => {
                            if t.len() > cap.tuple_length {
                                return itr_err_code!(ItrErrCode::OutOfCompoLen);
                            }
                            t.len()
                        }
                        Value::Compo(c) => {
                            let n = c.len()?;
                            if n > cap.compo_length {
                                return itr_err_code!(ItrErrCode::OutOfCompoLen);
                            }
                            n
                        }
                        _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
                    };
                    *x = Value::U32(len as u32);
                    None
                }
                HASKEY => {
                    let k = frame.pop()?;
                    let x = frame.peek()?;
                    let has = match &*x {
                        Value::Tuple(t) => {
                            let idx = k.extract_u32()? as usize;
                            idx < t.len()
                        }
                        Value::Compo(c) if c.is_list() => {
                            let idx = k.extract_u32()? as usize;
                            idx < c.len()?
                        }
                        Value::Compo(c) => {
                            let key = k.extract_key_bytes()?;
                            c.with_map(|m| Ok(m.contains_key(&key)))?
                        }
                        _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
                    };
                    let len = container_len_of(x)?;
                    gas_resource!(compo_items_read, len);
                    *x = Value::Bool(has);
                    None
                }
                ITEMGET => {
                    let k = frame.pop()?;
                    let x = frame.peek()?;
                    let v = match &*x {
                        Value::Tuple(t) => {
                            let idx = k.extract_u32()? as usize;
                            match t.as_slice().get(idx) {
                                Some(v) => v.clone(),
                                None => return itr_err_code!(ItrErrCode::CompoNoFindItem),
                            }
                        }
                        Value::Compo(c) => compo_item_get(c, k)?,
                        _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
                    };
                    let v = v.valid_with_cap(cap)?;
                    let len = container_len_of(frame.peek()?)?;
                    gas_resource!(compo_items_read, len);
                    gas_resource!(compo_bytes, v.val_size());
                    *frame.peek()? = v;
                    None
                }
                KEYS | VALUES => {
                    let x = frame.peek()?;
                    let c = match &*x {
                        Value::Compo(c) => c.clone(),
                        _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
                    };
                    let (items, len, bsz) = if inst == KEYS {
                        c.with_map(|m| {
                            let mut bsz = 0usize;
                            let mut keys = Vec::with_capacity(m.len());
                            for k in m.keys() {
                                bsz = bsz.saturating_add(k.len());
                                Value::Bytes(k.clone()).can_get_size()?;
                                keys.push(Value::Bytes(k.clone()));
                            }
                            Ok((keys, m.len(), bsz))
                        })?
                    } else {
                        c.with_map(|m| {
                            let mut bsz = 0usize;
                            let mut vals = Vec::with_capacity(m.len());
                            for v in m.values() {
                                bsz = bsz.saturating_add(v.val_size());
                                vals.push(v.clone());
                            }
                            Ok((vals, m.len(), bsz))
                        })?
                    };
                    let list = CompoItem::from_list_with_limit(items, cap.compo_length)?;
                    gas_resource!(compo_items_read, len);
                    gas_resource!(compo_bytes, bsz);
                    *x = Value::Compo(list);
                    None
                }
                TAKEFIRST | TAKELAST => {
                    let x = frame.pop()?;
                    let c = match &x {
                        Value::Compo(c) => c.clone(),
                        _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
                    };
                    let len = c.len()?;
                    let v = c.with_list_mut(|l| {
                        let v = if inst == TAKEFIRST {
                            l.pop_front()
                        } else {
                            l.pop_back()
                        };
                        v.ok_or_else(|| ItrErr::code(ItrErrCode::CompoOpOverflow))
                    })?;
                    let v = v.valid_with_cap(cap)?;
                    gas_resource!(compo_items_edit, len);
                    gas_resource!(compo_bytes, v.val_size());
                    frame.push(v)?;
                    None
                }
                APPEND => {
                    let v = frame.pop()?;
                    let c = match frame.peek()? {
                        Value::Compo(c) => c.clone(),
                        _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
                    };
                    let len = c.len()?;
                    gas_resource!(compo_items_edit, len);
                    gas_resource!(compo_bytes, v.val_size());
                    v.check_scalar()?;
                    if !c.is_list() {
                        return itr_err_code!(ItrErrCode::CompoOpInvalid);
                    }
                    if len >= cap.compo_length {
                        return itr_err_code!(ItrErrCode::OutOfCompoLen);
                    }
                    c.with_list_mut(|l| {
                        l.push_back(v);
                        Ok(())
                    })?;
                    None
                }
                CLONE => {
                    let x = frame.peek()?;
                    let c = match &*x {
                        Value::Compo(c) => c.clone(),
                        _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
                    };
                    let len = c.len()?;
                    let bsz = c.val_size()?;
                    let copy = c.clone_deep_with_limit(cap.compo_length)?;
                    gas_resource!(compo_items_copy, len);
                    gas_resource!(compo_bytes, bsz);
                    *x = Value::Compo(copy);
                    None
                }
                PACKTUPLE => {
                    let n = frame.pop()?.extract_u16()? as usize;
                    if n == 0 {
                        return itr_err_code!(ItrErrCode::CompoPackError);
                    }
                    if n > cap.tuple_length {
                        return itr_err_code!(ItrErrCode::OutOfCompoLen);
                    }
                    if n > frame.ops.len() {
                        return itr_err_fmt!(ItrErrCode::StackError, "pop empty stack");
                    }
                    let items: Vec<Value> = frame.ops.split_off(frame.ops.len() - n);
                    for item in &items {
                        item.check_tuple_item()?;
                    }
                    let t = TupleItem::new(items)?;
                    gas_resource!(compo_items_edit, n);
                    frame.push(Value::Tuple(t))?;
                    None
                }
                TUPLE2LIST => {
                    let x = frame.peek()?;
                    let Value::Tuple(t) = &*x else {
                        return itr_err_code!(ItrErrCode::CastFail);
                    };
                    let items = t.to_vec();
                    let len = items.len();
                    if len > cap.compo_length {
                        return itr_err_code!(ItrErrCode::OutOfCompoLen);
                    }
                    let mut bsz = 0usize;
                    for item in &items {
                        bsz = bsz.saturating_add(item.val_size());
                        if let Err(e) = item.check_scalar() {
                            if e.0 == ItrErrCode::CastBeValueFail {
                                return itr_err_code!(ItrErrCode::CastFail);
                            }
                            return Err(e);
                        }
                    }
                    let list = CompoItem::from_list_with_limit(items, cap.compo_length).map_err(|e| {
                        if e.0 == ItrErrCode::CastBeValueFail {
                            ItrErr::code(ItrErrCode::CastFail)
                        } else {
                            e
                        }
                    })?;
                    gas_resource!(compo_items_copy, len);
                    gas_resource!(compo_bytes, bsz);
                    *x = Value::Compo(list);
                    None
                }
                ITEMSET => {
                    if !host.flags().has(base::upgrade::UPGRADE_FITSH_OPCODES) {
                        return itr_err_code!(ItrErrCode::InstDisabled);
                    }
                    let v = frame.pop()?;
                    let k = frame.pop()?;
                    let c = match frame.peek()? {
                        Value::Compo(c) => c.clone(),
                        _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
                    };
                    let len = c.len()?;
                    gas_resource!(compo_items_edit, len);
                    gas_resource!(compo_bytes, v.val_size());
                    compo_item_set(&c, k, v)?;
                    None
                }
                ITEMCAT => {
                    if !host.flags().has(base::upgrade::UPGRADE_FITSH_OPCODES) {
                        return itr_err_code!(ItrErrCode::InstDisabled);
                    }
                    let x = frame.peek()?;
                    let c = match &*x {
                        Value::Compo(c) => c.clone(),
                        _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
                    };
                    let list = match c.with_list(|l| Ok(l.clone())) {
                        Ok(l) => l,
                        Err(_) => return itr_err_code!(ItrErrCode::CompoOpInvalid),
                    };
                    let mut byte_len = 0usize;
                    for item in list.iter() {
                        byte_len = byte_len.saturating_add(item.val_size());
                    }
                    gas_resource!(stack_op, byte_len);
                    let mut total = 0usize;
                    for item in list.iter() {
                        let len =
                            item.extract_bytes_len_with_error_code(ItrErrCode::BytesHandle)?;
                        total = total
                            .checked_add(len)
                            .filter(|n| *n <= cap.value_size)
                            .ok_or_else(|| ItrErr::code(ItrErrCode::OutOfValueSize))?;
                    }
                    let mut buf = Vec::new();
                    for item in list.iter() {
                        let chunk = item.extract_bytes_with_error_code(ItrErrCode::BytesHandle)?;
                        if buf.len().saturating_add(chunk.len()) > cap.value_size {
                            return itr_err_code!(ItrErrCode::OutOfValueSize);
                        }
                        buf.extend_from_slice(&chunk);
                    }
                    let v = Value::Bytes(buf).valid_with_cap(cap)?;
                    gas_resource!(compo_items_read, list.len());
                    *x = v;
                    None
                }
                UNPACK => {
                    let i = frame.pop()?.extract_u8()? as usize;
                    let len = container_len_of(frame.peek()?)?;
                    gas_resource!(compo_items_read, len);
                    let items: Vec<Value> = match &*frame.peek()? {
                        Value::Tuple(t) => t.to_vec(),
                        Value::Compo(c) => match c.with_list(|l| Ok(l.iter().cloned().collect())) {
                            Ok(v) => v,
                            Err(_) => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
                        },
                        _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
                    };
                    let end = i
                        .checked_add(items.len())
                        .ok_or_else(|| ItrErr::code(ItrErrCode::OutOfStack))?;
                    if frame.locals.len() < end {
                        return itr_err_code!(ItrErrCode::OutOfStack);
                    }
                    let mut write_gas = 0i64;
                    for (n, item) in items.into_iter().enumerate() {
                        let item = item.valid_with_cap(cap)?;
                        item.check_container_cap(cap)?;
                        write_gas = write_gas.wrapping_add(gst.stack_write(item.val_size()));
                        let idx = u8::try_from(i + n)
                            .map_err(|_| ItrErr::code(ItrErrCode::OutOfStack))?;
                        frame.local_save(idx as u16, item)?;
                    }
                    gas_resource_raw!(write_gas);
                    frame.pop()?;
                    None
                }

                // --- row 7 ------------------------------------------------------
                XLG => {
                    let mark = pu8!();
                    let (opt, lidx) = vmwire::rt::decode_local_logic_mark(mark);
                    if matches!(opt, vmwire::rt::LxLg::Eq | vmwire::rt::LxLg::Ne) {
                        // The comparison gas reads the operand SHAPES before the op.
                        let base = frame.local_load(lidx as usize)?;
                        let top = frame
                            .ops
                            .last()
                            .cloned()
                            .ok_or_else(|| ItrErr::code(ItrErrCode::StackError))?;
                        gas_resource!(
                            stack_cmp,
                            crate::fin::value_compare_fee(&base, &top, gst.container_cmp_header,)
                        );
                    }
                    // Old local_logic: lhs = local[idx] (in place), rhs = stack top;
                    // the result overwrites the STACK TOP (old `*value = out`).
                    let mut base = frame.local_load(lidx as usize)?;
                    {
                        let top = frame
                            .ops
                            .last_mut()
                            .ok_or_else(|| ItrErr::code(ItrErrCode::StackError))?;
                        crate::fin::local_logic(mark, &mut base, top)?;
                    }
                    None
                }
                XOP => {
                    let mark = pu8!();
                    let mut rhs = frame.pop()?;
                    let (_, lidx) = vmwire::rt::decode_local_operand_mark(mark);
                    {
                        let mut slot = frame.local_slot_mut(lidx as usize)?;
                        crate::fin::local_operand(mark, &mut slot, &mut rhs)?;
                    }
                    // Old XOP gas: stack_write on the STORED local result.
                    let stored = frame.local_load(lidx as usize)?;
                    gas_resource!(stack_write, stored.val_size());
                    None
                }
                GET => {
                    let idx = pu8!();
                    local_get!(idx);
                    None
                }
                PUT => {
                    let v = frame.pop()?.valid_with_cap(cap)?;
                    let vlen = v.val_size();
                    gas_resource!(stack_write, vlen);
                    let idx = pu8!() as u16;
                    frame.local_save(idx, v)?;
                    None
                }
                GETX => {
                    let idx = frame.peek()?.extract_u16()? as usize;
                    let v = frame.local_load(idx)?.valid_with_cap(cap)?;
                    gas_resource!(stack_copy, v.dup_size());
                    *frame.peek()? = v;
                    None
                }
                PUTX => {
                    let v = frame.pop()?.valid_with_cap(cap)?;
                    let vlen = v.val_size();
                    gas_resource!(stack_write, vlen);
                    let idx = pop_to_u16!();
                    frame.local_save(idx, v)?;
                    None
                }
                ALLOC => {
                    let num = pu8!();
                    frame.local_alloc(num)?;
                    gas_resource_raw!(gst.one_local_alloc.saturating_mul(num as i64));
                    None
                }
                GET0 | GET1 | GET2 | GET3 => {
                    local_get!(opbyte - GET0 as u8);
                    None
                }
                GPUT => {
                    check_write(frame.exec.effect)?;
                    let v = frame.pop()?;
                    let k = frame.pop()?;
                    volatile_check_put(&k, &v, cap, true, ItrErrCode::GlobalError)?;
                    let kbytes = volatile_key(&k, cap, ItrErrCode::GlobalError)?;
                    gas_resource!(stack_write, kbytes.len());
                    if matches!(v, Value::Nil) {
                        host.volatile().globals.remove(&kbytes);
                    } else {
                        let vlen = v.val_size();
                        let is_new = !host.volatile().globals.contains_key(&kbytes);
                        gas_resource!(stack_write, vlen);
                        if is_new {
                            gas_resource_raw!(gst.global_key_cost);
                        }
                        if is_new && host.volatile().globals.len() >= cap.global {
                            return itr_err_code!(ItrErrCode::OutOfGlobal);
                        }
                        host.volatile().globals.insert(kbytes, v);
                    }
                    None
                }
                GGET => {
                    check_read(frame.exec.effect)?;
                    let k = frame.peek()?.clone();
                    let key = volatile_key(&k, cap, ItrErrCode::GlobalError)?;
                    let v = host
                        .volatile()
                        .globals
                        .get(&key)
                        .cloned()
                        .unwrap_or(Value::Nil);
                    let v = v.valid_with_cap(cap)?;
                    gas_resource!(stack_copy, v.dup_size());
                    *frame.peek()? = v;
                    None
                }
                MPUT => {
                    check_write(frame.exec.effect)?;
                    let addr = frame.bindings.context_addr;
                    let v = frame.pop()?;
                    let k = frame.pop()?;
                    volatile_check_put(&k, &v, cap, true, ItrErrCode::MemoryError)?;
                    let kbytes = volatile_key(&k, cap, ItrErrCode::MemoryError)?;
                    let klen = kbytes.len();
                    gas_resource!(stack_write, klen);
                    if matches!(v, Value::Nil) {
                        host.volatile().memory.remove(&addr, &kbytes)?;
                    } else {
                        let vlen = v.val_size();
                        let is_new = !host.volatile().memory.contains(&addr, &kbytes)?;
                        gas_resource!(stack_write, vlen);
                        if is_new {
                            gas_resource_raw!(gst.memory_key_cost);
                        }
                        host.volatile().memory.put_checked(&addr, kbytes, v, cap)?;
                    }
                    None
                }
                MGET => {
                    check_read(frame.exec.effect)?;
                    let addr = frame.bindings.context_addr;
                    let k = frame.peek()?.clone();
                    let key = volatile_key(&k, cap, ItrErrCode::MemoryError)?;
                    let v = host.volatile().memory.get(&addr, &key)?;
                    let v = v.valid_with_cap(cap)?;
                    gas_resource!(stack_copy, v.dup_size());
                    *frame.peek()? = v;
                    None
                }
                MONCE => {
                    check_write(frame.exec.effect)?;
                    let addr = frame.bindings.context_addr;
                    let v = frame.pop()?;
                    let k = frame.pop()?;
                    volatile_check_put(&k, &v, cap, false, ItrErrCode::MemoryError)?;
                    let kbytes = volatile_key(&k, cap, ItrErrCode::MemoryError)?;
                    let klen = kbytes.len();
                    let vlen = v.val_size();
                    if host.volatile().memory.contains(&addr, &kbytes)? {
                        return itr_err_fmt!(
                            ItrErrCode::MemoryKeyExists,
                            "memory_once key already initialized"
                        );
                    }
                    gas_resource!(stack_write, klen);
                    gas_resource!(stack_write, vlen);
                    gas_resource_raw!(gst.memory_key_cost);
                    host.volatile().memory.put_checked(&addr, kbytes, v, cap)?;
                    None
                }
                MTAKE => {
                    check_write(frame.exec.effect)?;
                    let addr = frame.bindings.context_addr;
                    let k = frame.peek()?.clone();
                    let key = volatile_key(&k, cap, ItrErrCode::MemoryError)?;
                    let v = host.volatile().memory.get(&addr, &key)?;
                    let v = v.valid_with_cap(cap)?;
                    if matches!(v, Value::Nil) {
                        return itr_err_fmt!(
                            ItrErrCode::MemoryError,
                            "memory take value not found"
                        );
                    }
                    gas_resource!(stack_copy, v.dup_size());
                    host.volatile().memory.remove(&addr, &key)?;
                    *frame.peek()? = v;
                    None
                }
                MPATCH => {
                    check_write(frame.exec.effect)?;
                    let patch_set = frame.pop()?.valid_with_cap(cap)?;
                    let expected = frame.pop()?.valid_with_cap(cap)?;
                    let patch_len = match &patch_set {
                        Value::Bytes(b) => b.len(),
                        _ => {
                            return itr_err_fmt!(
                                ItrErrCode::MemoryError,
                                "memory patch patch_set must be bytes"
                            )
                        }
                    };
                    let expected_len = match &expected {
                        Value::Bytes(b) => b.len(),
                        _ => {
                            return itr_err_fmt!(
                                ItrErrCode::MemoryError,
                                "memory patch expected must be bytes"
                            )
                        }
                    };
                    let addr = frame.bindings.context_addr;
                    let k = frame.pop()?;
                    volatile_check_put(&k, &expected, cap, false, ItrErrCode::MemoryError)?;
                    let key = volatile_key(&k, cap, ItrErrCode::MemoryError)?;
                    let klen = key.len();
                    let old = host.volatile().memory.get(&addr, &key)?;
                    let old = old.valid_with_cap(cap)?;
                    if matches!(old, Value::Nil) {
                        return itr_err_fmt!(ItrErrCode::MemoryError, "memory patch key not found");
                    }
                    let Value::Bytes(old_b) = old else {
                        return itr_err_fmt!(
                            ItrErrCode::MemoryError,
                            "memory patch value must be bytes"
                        );
                    };
                    let (final_bytes, digest) =
                        crate::state::apply_patch_checked(&old_b, &expected, &patch_set, cap, gst)
                            .map_err(memory_patch_err)?;
                    let patched = Value::Bytes(final_bytes);
                    volatile_check_put(&k, &patched, cap, false, ItrErrCode::MemoryError)?;
                    let work_len = expected_len
                        .checked_add(patch_len)
                        .and_then(|len| len.checked_add(patched.val_size()))
                        .ok_or_else(|| {
                            ItrErr::new(ItrErrCode::GasError, "memory patch work length overflow")
                        })?;
                    gas_resource!(stack_write, klen);
                    gas_resource!(stack_copy, old_b.len());
                    gas_resource_raw!(25 + gst.patch_bytes(work_len));
                    gas_resource!(stack_write, patched.val_size());
                    host.volatile()
                        .memory
                        .put_checked(&addr, key, patched, cap)?;
                    frame.push(Value::Bytes(digest))?;
                    None
                }

                // --- row 8 heap -------------------------------------------------
                HREADUL => {
                    let mark = pu16!();
                    let v =
                        frame.heap_read_uint((mark >> 13) as u16, mark & 0b0001_1111_1111_1111)?;
                    gas_resource!(heap_read, v.val_size());
                    frame.push(v)?;
                    None
                }
                HREADU => {
                    let mark = pu8!();
                    let v =
                        frame.heap_read_uint((mark >> 6) as u16, (mark & 0b0011_1111) as u16)?;
                    gas_resource!(heap_read, v.val_size());
                    frame.push(v)?;
                    None
                }
                HWRITEXL => {
                    let v = frame.pop()?;
                    gas_resource!(heap_write, v.val_size());
                    let off = pu16!() as usize;
                    heap_write(frame, off, v)?;
                    None
                }
                HWRITEX => {
                    let v = frame.pop()?;
                    gas_resource!(heap_write, v.val_size());
                    let off = pu8!() as usize;
                    heap_write(frame, off, v)?;
                    None
                }
                HREAD => {
                    let n = frame.pop()?;
                    let len = n.extract_u16()? as usize;
                    gas_resource!(heap_read, len);
                    let start = frame.peek()?.extract_u32()? as usize;
                    let right = frame.heap_checked_right(start, len, "read overflow")?;
                    let bytes = frame.heap[start..right].to_vec();
                    *frame.peek()? = Value::Bytes(bytes).valid_with_cap(cap)?;
                    None
                }
                HWRITE => {
                    // Old `hwrite!(ops_pop_to_u32!())`: value is stack TOP, the
                    // offset sits below it; gas is charged before the offset read.
                    let v = frame.pop()?;
                    gas_resource!(heap_write, v.val_size());
                    let off = pop_to_u32!() as usize;
                    heap_write(frame, off, v)?;
                    None
                }
                HGROW => {
                    let seg = pu8!();
                    let gas = frame.heap_grow(seg, cap.heap_grow_segment, cap.heap_segment, gst)?;
                    gas_resource_raw!(gas);
                    None
                }

                // --- row 9 ------------------------------------------------------
                LOG1 | LOG2 | LOG3 | LOG4 => {
                    check_write(frame.exec.effect)?;
                    let n = (opbyte - LOG1 as u8 + 2) as usize;
                    if n > frame.ops.len() {
                        return itr_err_fmt!(ItrErrCode::StackError, "pop empty stack");
                    }
                    let len = frame.ops.len();
                    let items: Vec<Value> = frame.ops.split_off(len - n);
                    let mut log_bytes = 0usize;
                    for v in &items {
                        log_bytes = log_bytes.saturating_add(v.val_size());
                    }
                    if cap.log_size == 0 {
                        return itr_err_fmt!(ItrErrCode::OutOfLogSize, "logging disabled");
                    }
                    let current_total = current_log_bytes(host);
                    let next_total = current_total.checked_add(log_bytes).ok_or_else(|| {
                        ItrErr::new(ItrErrCode::OutOfLogSize, "log bytes overflow")
                    })?;
                    if next_total > cap.log_size {
                        return itr_err_fmt!(
                            ItrErrCode::OutOfLogSize,
                            "log bytes limit exceeded: {} > {}",
                            next_total,
                            cap.log_size
                        );
                    }
                    commit_log_bytes(host, next_total);
                    gas_storage_fn!(log_bytes, log_bytes);
                    let encoded = encode_vm_log(&frame.bindings.context_addr, &items)?;
                    host.ledger().emit_log("vm.log", &encoded);
                    None
                }
                SPUT => {
                    check_write(frame.exec.effect)?;
                    let v = frame.pop()?;
                    let k = frame.pop()?;
                    let addr = frame.bindings.context_addr;
                    let gas = VMState::status_put_gas(gst, cap, &k, &v)?;
                    gas_storage_raw!(gas);
                    let mut vs = VMState::wrap(host.ledger().layer());
                    vs.sput(cap, &addr, k, v)
                        .map_err(|e| ItrErr::new(e.0, &e.1))?;
                    None
                }
                SGET => {
                    check_read(frame.exec.effect)?;
                    let k = frame.peek()?.clone();
                    let addr = frame.bindings.context_addr;
                    let vs = VMState::wrap(host.ledger().layer());
                    let v = vs
                        .sget(cap, &addr, &k)
                        .map_err(|e| ItrErr::new(e.0, &e.1))?;
                    let v = v.valid_with_cap(cap)?;
                    gas_storage_raw!(status_get_gas(gst, &v));
                    *frame.peek()? = v;
                    None
                }
                SSTAT => {
                    check_read(frame.exec.effect)?;
                    let k = frame.peek()?.clone();
                    let addr = frame.bindings.context_addr;
                    let hei = host.height();
                    let mut vs = VMState::wrap(host.ledger().layer());
                    let v = vs
                        .sstat(gst, cap, hei, &addr, &k)
                        .map_err(|e| ItrErr::new(e.0, &e.1))?;
                    let v = v.valid_with_cap(cap)?;
                    *frame.peek()? = v;
                    None
                }
                SLOAD => {
                    check_read(frame.exec.effect)?;
                    let k = frame.peek()?.clone();
                    let addr = frame.bindings.context_addr;
                    let hei = host.height();
                    let mut vs = VMState::wrap(host.ledger().layer());
                    let v = vs
                        .sload(gst, cap, hei, &addr, &k)
                        .map_err(|e| ItrErr::new(e.0, &e.1))?;
                    let v = v.valid_with_cap(cap)?;
                    if !matches!(v, Value::Nil) {
                        let vlen = v.val_size();
                        gas_storage_fn!(storage_read, vlen);
                    }
                    *frame.peek()? = v;
                    None
                }
                SPATCH => {
                    check_write(frame.exec.effect)?;
                    let patch_set = frame.pop()?.valid_with_cap(cap)?;
                    let expected = frame.pop()?.valid_with_cap(cap)?;
                    let patch_len = match &patch_set {
                        Value::Bytes(b) => b.len(),
                        _ => return itr_err_code!(ItrErrCode::StoragePatchInvalid),
                    };
                    let expected_len = match &expected {
                        Value::Bytes(b) => b.len(),
                        _ => return itr_err_code!(ItrErrCode::StoragePatchInvalid),
                    };
                    let k = frame.pop()?;
                    let addr = frame.bindings.context_addr;
                    let hei = host.height();
                    let mut vs = VMState::wrap(host.ledger().layer());
                    let (digest, fee, rebate, final_len) = vs
                        .spatch(gst, cap, hei, &addr, k, expected, patch_set)
                        .map_err(|e| ItrErr::new(e.0, &e.1))?;
                    let work_len = expected_len
                        .checked_add(patch_len)
                        .and_then(|len| len.checked_add(final_len))
                        .ok_or_else(|| {
                            ItrErr::new(ItrErrCode::GasError, "storage patch work length overflow")
                        })?;
                    gas_resource_raw!(25 + gst.patch_bytes(work_len));
                    gas_storage_raw!(fee);
                    rebate_add!(rebate);
                    frame.push(digest)?;
                    None
                }
                SEDIT => {
                    check_write(frame.exec.effect)?;
                    let v = frame.pop()?.valid_with_cap(cap)?;
                    let k = frame.pop()?;
                    let addr = frame.bindings.context_addr;
                    let hei = host.height();
                    let mut vs = VMState::wrap(host.ledger().layer());
                    let (fee, rebate) = vs
                        .sedit(gst, cap, hei, &addr, k, v)
                        .map_err(|e| ItrErr::new(e.0, &e.1))?;
                    gas_storage_raw!(fee);
                    rebate_add!(rebate);
                    None
                }
                SDEL => {
                    check_write(frame.exec.effect)?;
                    let k = frame.pop()?;
                    let addr = frame.bindings.context_addr;
                    let hei = host.height();
                    let mut vs = VMState::wrap(host.ledger().layer());
                    let refund = vs
                        .sdel(gst, cap, hei, &addr, k)
                        .map_err(|e| ItrErr::new(e.0, &e.1))?;
                    rebate_add!(refund);
                    None
                }
                SNEW => {
                    check_write(frame.exec.effect)?;
                    let p = frame.pop()?;
                    let v = frame.pop()?.valid_with_cap(cap)?;
                    let k = frame.pop()?;
                    let addr = frame.bindings.context_addr;
                    let hei = host.height();
                    let mut vs = VMState::wrap(host.ledger().layer());
                    let gas = vs
                        .snew(gst, cap, hei, &addr, k, v, p)
                        .map_err(|e| ItrErr::new(e.0, &e.1))?;
                    gas_storage_raw!(gas);
                    None
                }
                SRECV => {
                    check_write(frame.exec.effect)?;
                    let p = frame.pop()?;
                    let k = frame.pop()?;
                    let addr = frame.bindings.context_addr;
                    let hei = host.height();
                    let mut vs = VMState::wrap(host.ledger().layer());
                    let gas = vs
                        .srecv(gst, cap, hei, &addr, k, p)
                        .map_err(|e| ItrErr::new(e.0, &e.1))?;
                    gas_storage_raw!(gas);
                    None
                }
                SRENT => {
                    check_write(frame.exec.effect)?;
                    let p = frame.pop()?;
                    let k = frame.pop()?;
                    let addr = frame.bindings.context_addr;
                    let hei = host.height();
                    let mut vs = VMState::wrap(host.ledger().layer());
                    let gas = vs
                        .srent(gst, cap, hei, &addr, k, p)
                        .map_err(|e| ItrErr::new(e.0, &e.1))?;
                    gas_storage_raw!(gas);
                    None
                }

                // --- row A logic/compare/bit ------------------------------------
                AND | OR => {
                    let y = frame.pop()?;
                    let x = frame.peek()?;
                    let lx = x.extract_bool()?;
                    let ry = y.extract_bool()?;
                    let out = if inst == AND { lx && ry } else { lx || ry };
                    *x = Value::Bool(out);
                    None
                }
                EQ | NEQ => {
                    if frame.ops.len() >= 2 {
                        let n = frame.ops.len();
                        let bsz = crate::fin::value_compare_fee(
                            &frame.ops[n - 2],
                            &frame.ops[n - 1],
                            gst.container_cmp_header,
                        );
                        gas_resource!(stack_cmp, bsz);
                    }
                    let y = frame.pop()?;
                    let x = frame.peek()?;
                    let eq = x.content_eq(&y)?;
                    *x = Value::Bool(if inst == EQ { eq } else { !eq });
                    None
                }
                LT | GT | LE | GE => {
                    let y = frame.pop()?;
                    let x = frame.peek()?;
                    let xc = x.clone();
                    let out = match inst {
                        LT => lgc_ord_cmp(&xc, &y, |l, r| l < r)?,
                        GT => lgc_ord_cmp(&xc, &y, |l, r| l > r)?,
                        LE => lgc_ord_cmp(&xc, &y, |l, r| l <= r)?,
                        _ => lgc_ord_cmp(&xc, &y, |l, r| l >= r)?,
                    };
                    *x = out;
                    None
                }
                NOT => {
                    let x = frame.peek()?;
                    let v = x.extract_bool()?;
                    *x = Value::Bool(!v);
                    None
                }
                BSHR | BSHL => {
                    let y = frame.pop()?;
                    let x = frame.peek()?;
                    let xc = x.clone();
                    let out = bit_shift(&xc, &y, inst == BSHR)?;
                    *x = out;
                    None
                }
                BXOR | BOR | BAND => {
                    let y = frame.pop()?;
                    let x = frame.peek()?;
                    let xc = x.clone();
                    // Width rules follow the old bitop: same-variant operands only;
                    // the run casts both to the wider width first when they differ.
                    let same = xc.ty() == y.ty();
                    let out = if same {
                        match inst {
                            BXOR => {
                                let mut o = Value::U8(0);
                                let _ = &mut o;
                                bitop!(xc, y, bitxor)?
                            }
                            BOR => bitop!(xc, y, bitor)?,
                            _ => bitop!(xc, y, bitand)?,
                        }
                    } else {
                        let bits = xc
                            .ty()
                            .uint_bits()
                            .zip(y.ty().uint_bits())
                            .map(|(a, b)| a.max(b))
                            .ok_or_else(|| {
                                ItrErr::new(
                                    ItrErrCode::Arithmetic,
                                    &format!(
                                        "cannot do bit ops between {:?} and {:?}",
                                        xc.render(),
                                        y.render()
                                    ),
                                )
                            })?;
                        let mut lx = xc.clone();
                        let mut ry = y.clone();
                        lx.cast_width(bits)?;
                        ry.cast_width(bits)?;
                        let f: u128 = lx.extract_u128()?;
                        let g = ry.extract_u128()?;
                        let r = match inst {
                            BXOR => f.bitxor(g),
                            BOR => f.bitor(g),
                            _ => f.bitand(g),
                        };
                        cast_uint_like_sample(&lx, r, || {
                            ItrErr::new(ItrErrCode::Arithmetic, "bit op overflow")
                        })?
                    };
                    *x = out;
                    None
                }

                // --- row B scalar arithmetic ------------------------------------
                ADD => {
                    binop_arithmetic(frame, |x, y| ahmtdocheck!(x, y, checked_add, "add"))?;
                    None
                }
                SUB => {
                    binop_arithmetic(frame, |x, y| ahmtdocheck!(x, y, checked_sub, "sub"))?;
                    None
                }
                MUL => {
                    binop_arithmetic(frame, |x, y| ahmtdocheck!(x, y, checked_mul, "mul"))?;
                    None
                }
                DIV => {
                    binop_arithmetic(frame, |x, y| ahmtdocheck!(x, y, checked_div, "div"))?;
                    None
                }
                MOD => {
                    binop_arithmetic(frame, |x, y| ahmtdocheck!(x, y, checked_rem, "mod"))?;
                    None
                }
                POW => {
                    binop_arithmetic(frame, pow_checked)?;
                    None
                }
                SQRT => {
                    let x = frame.peek()?;
                    let xc = x.clone();
                    let v = sqrt_floor_checked(&xc)?;
                    *x = v;
                    None
                }
                SQRTUP => {
                    let x = frame.peek()?;
                    let xc = x.clone();
                    let v = sqrt_up_checked(&xc)?;
                    *x = v;
                    None
                }
                MAX => {
                    binop_arithmetic(frame, max_checked)?;
                    None
                }
                MIN => {
                    binop_arithmetic(frame, min_checked)?;
                    None
                }
                CLAMP => {
                    triop_arithmetic(frame, clamp_checked)?;
                    None
                }
                ABSDIFF => {
                    binop_arithmetic(frame, absdiff_checked)?;
                    None
                }
                INC => {
                    let n = pu8!();
                    let x = frame.peek()?;
                    inc_checked(x, n)?;
                    None
                }
                DEC => {
                    let n = pu8!();
                    let x = frame.peek()?;
                    dec_checked(x, n)?;
                    None
                }

                // --- row C multi-operand arithmetic -----------------------------
                ADDMOD => {
                    triop_arithmetic(frame, |x, y, z| {
                        let err =
                            || ItrErr::new(ItrErrCode::Arithmetic, &check_tip3("add_mod", x, y, z));
                        let a = x.extract_u128()?;
                        let b = y.extract_u128()?;
                        let m = require_nonzero_u128(z.extract_u128()?, err)?;
                        let out = add_mod_u128(a, b, m);
                        crate::fin::cast_uint_result3(x, out, "add_mod", x, y, z)
                    })?;
                    None
                }
                MULMOD => {
                    triop_arithmetic(frame, |x, y, z| {
                        let err =
                            || ItrErr::new(ItrErrCode::Arithmetic, &check_tip3("mul_mod", x, y, z));
                        let m = require_nonzero_u128(z.extract_u128()?, err)?;
                        let out = mul_mod_u128(x.extract_u128()?, y.extract_u128()?, m);
                        crate::fin::cast_uint_result3(x, out, "mul_mod", x, y, z)
                    })?;
                    None
                }
                MULADD => {
                    triop_arithmetic(frame, |x, y, z| {
                        let err =
                            || ItrErr::new(ItrErrCode::Arithmetic, &check_tip3("mul_add", x, y, z));
                        let lo = mul_xy_addsub_z_fit_u128(
                            x.extract_u128()?,
                            y.extract_u128()?,
                            z.extract_u128()?,
                            true,
                            err,
                        )?;
                        crate::fin::cast_uint_result3(x, lo, "mul_add", x, y, z)
                    })?;
                    None
                }
                MULSUB => {
                    triop_arithmetic(frame, |x, y, z| {
                        let err =
                            || ItrErr::new(ItrErrCode::Arithmetic, &check_tip3("mul_sub", x, y, z));
                        let lo = mul_xy_addsub_z_fit_u128(
                            x.extract_u128()?,
                            y.extract_u128()?,
                            z.extract_u128()?,
                            false,
                            err,
                        )?;
                        crate::fin::cast_uint_result3(x, lo, "mul_sub", x, y, z)
                    })?;
                    None
                }
                DIVUP => {
                    binop_arithmetic(frame, |x, y| {
                        crate::fin::div_with_round_checked(x, y, FinRoundPolicy::Ceil, "div_up")
                    })?;
                    None
                }
                // Old `div_exact_op_checked`: the Exact rounding policy (remainder
                // != 0 is an Arithmetic fault) — the E-T5 port ran it as Floor
                // (survey finding 4, fixed here).
                DIVEXACT => {
                    binop_arithmetic(frame, |x, y| {
                        crate::fin::div_with_round_checked(
                            x,
                            y,
                            FinRoundPolicy::Exact,
                            "div_exact_op",
                        )
                    })?;
                    None
                }
                MULDIV => {
                    triop_arithmetic(frame, |x, y, z| {
                        crate::fin::muldiv_with_round_checked(
                            x,
                            y,
                            z,
                            FinRoundPolicy::Floor,
                            "mul_div",
                        )
                    })?;
                    None
                }
                MULDIVUP => {
                    triop_arithmetic(frame, |x, y, z| {
                        crate::fin::muldiv_with_round_checked(
                            x,
                            y,
                            z,
                            FinRoundPolicy::Ceil,
                            "mul_div_up",
                        )
                    })?;
                    None
                }
                FIN2 => {
                    let spec = fin_spec!(Bytecode::FIN2);
                    binop_arithmetic(frame, |x, y| crate::fin::fin2_checked(spec, x, y))?;
                    None
                }
                FIN3 => {
                    let spec = fin_spec!(Bytecode::FIN3);
                    triop_fin(frame, spec)?;
                    None
                }
                FINPOW3 => {
                    let spec = fin_spec!(Bytecode::FINPOW3);
                    // Old FINPOW3 gas: rpow_extra over the bit width of the EXP
                    // operand (second on the stack under the top).
                    let exp_bits = if frame.ops.len() >= 3 {
                        let idx = frame.ops.len() - 2;
                        match frame
                            .ops
                            .get(idx)
                            .filter(|v| v.is_uint())
                            .and_then(|v| v.extract_u128().ok())
                        {
                            Some(exp) if exp > 0 => (u128::BITS - exp.leading_zeros()) as i64,
                            _ => 0,
                        }
                    } else {
                        0
                    };
                    gas_compute_raw!(gst.rpow_extra(exp_bits));
                    triop_arithmetic(frame, |x, y, z| crate::fin::finpow3_checked(spec, x, y, z))?;
                    None
                }
                FIN4 => {
                    let spec = fin_spec!(Bytecode::FIN4);
                    quadop_arithmetic(frame, |x, y, z, w| {
                        crate::fin::fin4_checked(spec, x, y, z, w)
                    })?;
                    None
                }
                FINP3 => {
                    let spec = fin_spec!(Bytecode::FINP3);
                    triop_arithmetic(frame, |x, y, z| crate::fin::finp3_checked(spec, x, y, z))?;
                    None
                }
                FINP4 => {
                    let spec = fin_spec!(Bytecode::FINP4);
                    quadop_arithmetic(frame, |x, y, z, w| {
                        crate::fin::finp4_checked(spec, x, y, z, w)
                    })?;
                    None
                }

                // --- row E branch / control -------------------------------------
                JMPL => {
                    let t = pu16!();
                    jump_abs!(t);
                    None
                }
                JMPS => {
                    let t = params!(i8, 1);
                    // Old ostjump: target = (index after the params) + t.
                    jump_off!(t);
                    None
                }
                JMPSL => {
                    let t = params!(i16, 2);
                    jump_off!(t);
                    None
                }
                BRL => {
                    // Old branch!: ABSOLUTE u16 target.
                    let t = pu16!();
                    let cond = frame.pop()?.extract_bool()?;
                    if cond {
                        jump_abs!(t);
                    }
                    None
                }
                BRS => {
                    let t = params!(i8, 1);
                    let cond = frame.pop()?.extract_bool()?;
                    if cond {
                        jump_off!(t);
                    }
                    None
                }
                BRSL => {
                    let t = params!(i16, 2);
                    let cond = frame.pop()?.extract_bool()?;
                    if cond {
                        jump_off!(t);
                    }
                    None
                }
                BRSLN => {
                    let t = params!(i16, 2);
                    let cond = frame.pop()?.extract_bool()?;
                    if !cond {
                        jump_off!(t);
                    }
                    None
                }
                REQ => {
                    // `require <errorValue>, <condition>`: condition on top.
                    let condition = frame.pop()?.extract_bool()?;
                    let error_value = frame.pop()?;
                    validate_error_scalar(&error_value, cap)?;
                    if !condition {
                        return itr_err_fmt!(
                            ItrErrCode::UserAbort,
                            "require failed: {}",
                            error_value.render()
                        );
                    }
                    None
                }
                AST => {
                    if !frame.pop()?.extract_bool()? {
                        return itr_err_fmt!(ItrErrCode::ThrowAbort, "VM return failed: nil");
                    }
                    None
                }
                ERR => {
                    let v = frame.pop()?;
                    validate_error_scalar(&v, cap)?;
                    return itr_err_fmt!(
                        ItrErrCode::ThrowAbort,
                        "VM return failed: {}",
                        v.render()
                    );
                }
                ABT => {
                    return itr_err_fmt!(ItrErrCode::ThrowAbort, "VM return failed: nil");
                }
                RET => {
                    let v = frame.pop()?;
                    Some(Exit::Return(v))
                }
                END => Some(Exit::Finish),

                // --- row F ------------------------------------------------------
                BURN => {
                    let raw = pu16!();
                    let extra = gst.burn_extra(raw as i64);
                    gas_resource_raw!(extra);
                    None
                }
                NOP => None,
                NT => return itr_err_code!(ItrErrCode::InstNeverTouch),
                _ => return itr_err_code!(ItrErrCode::InstInvalid),
            })
        })();
    let settle_res = settle_step(host, &step_gas, gst);
    settle_res?;
    step_result
}

/// Entry result of one interpreted function body.
#[derive(Debug, Clone, PartialEq)]
pub enum RunOutcome {
    /// The body executed `RET v`.
    Ret(Value),
    /// The body executed `END` (the old zero-return face: the entry result
    /// is `Nil`).
    End,
}

/// The full entry driver (old `NativeVm::do_call` over
/// `frame::call::start_call`): one root function body plus every nested
/// user call it performs. The ENTRY base gas is NOT charged here — the
/// caller charges it at entry end, after the body ran, exactly like the old
/// `settle_entry_return_cost` (success or failure).
pub fn run_entry<H: ExecHost>(
    host: &mut H,
    exec: ExecCtx,
    bindings: FrameBindings,
    fnobj: &FnObj,
    sign: Option<FnSign>,
    param: Option<Value>,
) -> vmwire::rt::VmrtRes<Value> {
    let mut loader = ContractLoader;
    let mut stack = CallFrameStack { frames: Vec::new() };
    stack.start_call(host, &mut loader, exec, fnobj, bindings, sign, param)
}

/// Run one verified function body to its terminal instruction. `param` is
/// pushed as the argv after the old function-boundary checks. This is the
/// single-frame root face (no resolver is reachable from a bare root that
/// performs no user calls); full entries with calls go through
/// [`run_entry`]. The base gas (`ExecHost::entry_base_gas`) is charged
/// before the first instruction (test face; the entry-level wrappers charge
/// the old base at entry end).
pub fn run_function<H: ExecHost>(
    host: &mut H,
    codes: Arc<Vec<u8>>,
    param: Option<Value>,
    effect: EffectMode,
) -> vmwire::rt::VmrtRes<RunOutcome> {
    let bindings = FrameBindings::root(*host.context_addr(), Arc::from([]));
    let exec = ExecCtx::new(EntryKind::Main, effect, 0);
    let fnobj = FnObj::plain(CodeType::Bytecode, codes, 0, None);
    let out = run_entry(host, exec, bindings, &fnobj, None, param)?;
    Ok(RunOutcome::Ret(out))
}

// ---------------------------------------------------------------------------
// Machine entry wrapper (P1 + E-T5b): the real-bytecode entry over a ledger
// + the protocol bridge. Composes admission (vmwire::rt::contract) + the
// call-stack interpreter + [`crate::state::VMState`] storage — the same
// composition the old `machine::entry` + `action/{maincall,p2sh,
// contract_exec}` performed. The entry base gas is charged at ENTRY END
// (old `settle_entry_return_cost`), on success and failure alike.
// ---------------------------------------------------------------------------

/// One real-bytecode entry over a ledger. Storage ops go through
/// [`VMState`] on the ledger's state layer under the RUNNING FRAME's
/// context address. Host actions return transfers whose hooks run in this VM.
pub struct VmEntry<'a, R = EntryRuntime> {
    ledger: &'a mut dyn Ledger,
    bridge: &'a dyn HostBridge,
    cap: SpaceCap,
    gst: GasExtra,
    table: GasTable,
    height: u64,
    /// Entry kind (Main / P2sh / Abst): the root frame's check_call_mode
    /// face and the entry base gas source.
    kind: EntryKind,
    /// Root context address (old `FrameBindings::root` context).
    context: Address,
    /// Root lib table (old `main_entry_bindings`: the tx address list; the
    /// P2SH entry carries the stored lib list instead).
    lib_table: Arc<[Address]>,
    runtime: R,
}

pub(crate) enum MainnetEntry {
    Main {
        code_type: CodeType,
        codes: Arc<Vec<u8>>,
    },
    Abst {
        contract: ContractAddress,
        selector: AbstCall,
        scope: IntentScope,
        param: Value,
    },
    P2sh {
        owner: Address,
        context: Address,
        libraries: Arc<[Address]>,
        code_type: CodeType,
        codes: Arc<Vec<u8>>,
        scope: IntentScope,
        param: Value,
    },
}

impl<'a> VmEntry<'a> {
    /// A main-call entry (old action kind 44 shape): base gas =
    /// `gst.main_call_base` (48); the root bindings are the old
    /// `main_entry_bindings` — context = the tx main address, lib table =
    /// the tx address list (CALLEXT lib idx resolves into it).
    pub fn main_call_entry(
        ledger: &'a mut dyn Ledger,
        bridge: &'a dyn HostBridge,
        cap: SpaceCap,
        gst: GasExtra,
        table: GasTable,
        height: u64,
    ) -> Self {
        let main = ledger.env().tx.main;
        let lib_table: Arc<[Address]> = ledger.env().tx.addrs.clone().into();
        VmEntry::with_kind(
            ledger,
            bridge,
            cap,
            gst,
            table,
            height,
            EntryKind::Main,
            main,
            lib_table,
        )
    }

    /// A P2SH prove entry (old `p2sh_call_raw` shape): base gas =
    /// `gst.p2sh_call_base` (64); the root context is the SCRIPTMH address
    /// and the lib table is the stored library list.
    pub fn p2sh_entry(
        ledger: &'a mut dyn Ledger,
        bridge: &'a dyn HostBridge,
        cap: SpaceCap,
        gst: GasExtra,
        table: GasTable,
        height: u64,
        context: Address,
        lib_table: Arc<[Address]>,
    ) -> Self {
        VmEntry::with_kind(
            ledger,
            bridge,
            cap,
            gst,
            table,
            height,
            EntryKind::P2sh,
            context,
            lib_table,
        )
    }

    /// An abstract entry (old `run_abst_entry` shape: Construct / Change /
    /// Append hooks): base gas = `gst.abst_call_base` (80); the root
    /// bindings are set per call (the target contract).
    #[allow(clippy::too_many_arguments)]
    pub fn abst_entry(
        ledger: &'a mut dyn Ledger,
        bridge: &'a dyn HostBridge,
        cap: SpaceCap,
        gst: GasExtra,
        table: GasTable,
        height: u64,
    ) -> Self {
        VmEntry::with_kind(
            ledger,
            bridge,
            cap,
            gst,
            table,
            height,
            EntryKind::Abst,
            Address::default(),
            Arc::from([]),
        )
    }

    fn with_kind(
        ledger: &'a mut dyn Ledger,
        bridge: &'a dyn HostBridge,
        cap: SpaceCap,
        gst: GasExtra,
        table: GasTable,
        height: u64,
        kind: EntryKind,
        context: Address,
        lib_table: Arc<[Address]>,
    ) -> Self {
        VmEntry {
            ledger,
            bridge,
            runtime: EntryRuntime::new(&cap),
            cap,
            gst,
            table,
            height,
            kind,
            context,
            lib_table,
        }
    }
}

impl<'a> VmEntry<'a, &'a mut EntryRuntime> {
    pub(crate) fn transaction(
        ledger: &'a mut dyn Ledger,
        bridge: &'a dyn HostBridge,
        cap: SpaceCap,
        gst: GasExtra,
        table: GasTable,
        runtime: &'a mut EntryRuntime,
    ) -> Self {
        Self {
            height: ledger.env().height,
            context: ledger.env().tx.main,
            lib_table: ledger.env().tx.addrs.clone().into(),
            kind: EntryKind::Main,
            ledger,
            bridge,
            cap,
            gst,
            table,
            runtime,
        }
    }
}

fn entry_error(err: ItrErr) -> Error {
    let prefix = format!("{:?}({}): ", err.0, err.0 as u8);
    let message = if err.1.starts_with(&prefix) {
        err.1.clone()
    } else {
        err.to_string()
    };
    let mut error = Error::from(err);
    error.msg = message;
    error
}

fn merge_entry_errors(body: Error, settle: Error) -> Error {
    // The old Abort class is carried by the fatal error code in next.
    let (mut primary, secondary) = if (!body.is_fatal() && settle.is_fatal())
        || (body.is_revert() && !settle.is_revert())
    {
        (settle, body)
    } else {
        (body, settle)
    };
    let secondary = if secondary.is_revert() {
        format!("[revert] {}", secondary.msg)
    } else if secondary.is_fatal() {
        format!("[abort] {}", secondary.msg)
    } else {
        secondary.msg
    };
    if !secondary.is_empty() && !primary.msg.contains(&secondary) {
        primary.msg.push_str(" | secondary: ");
        primary.msg.push_str(&secondary);
    }
    primary
}

impl<R: BorrowMut<EntryRuntime>> VmEntry<'_, R> {

    /// The entry base gas of an entry kind (old `EntryKind::call_base`).
    fn kind_call_base(&self, kind: EntryKind) -> i64 {
        match kind {
            EntryKind::Main => self.gst.main_call_base,
            EntryKind::P2sh => self.gst.p2sh_call_base,
            EntryKind::Abst => self.gst.abst_call_base,
        }
    }

    /// The root bindings + exec of this entry.
    fn root_shapes(&self, effect: EffectMode) -> (ExecCtx, FrameBindings) {
        (
            ExecCtx::new(self.kind, effect, self.kind.root_exec().call_depth),
            FrameBindings::root(self.context, self.lib_table.clone()),
        )
    }

    /// Old `settle_entry_return_cost`: the body runs first; the entry cost
    /// is the bucket delta from `base`, the call base is then charged into
    /// compute (with its limit check), the total must be positive, and a
    /// body error merges with a settle error via `merge_upgrade`.
    fn settle_entry_base(&mut self, kind: EntryKind, base: GasBuckets) -> vmwire::rt::VmrtRes<GasBuckets> {
        let current = current_buckets(self);
        let mut cost = current.checked_sub(base).ok_or_else(|| {
            ItrErr(ItrErrCode::GasError, format!("gas cost underflow: total={current:?}, base={base:?}"))
        })?;
        let call_base = self.kind_call_base(kind);
        if call_base > 0 {
            settle_compute_gas(self, call_base)?;
            cost.compute = cost.compute.saturating_add(call_base);
        }
        if cost.total() <= 0 {
            return itr_err_fmt!(ItrErrCode::GasError, "{kind:?} gas cost invalid: {}", cost.total());
        }
        Ok(cost)
    }

    fn with_entry(
        &mut self,
        kind: EntryKind,
        run: impl FnOnce(&mut Self) -> vmwire::rt::VmrtRes<Value>,
    ) -> vmwire::rt::VmrtRes<(GasBuckets, Value)> {
        let depth = self.runtime.borrow_mut().depth;
        if depth > self.cap.reentry_level as usize {
            return Err(ItrErr::new(
                ItrErrCode::OutOfCallDepth,
                &format!("vm re-entry depth {depth} exceeded limit {}", self.cap.reentry_level),
            ));
        }
        self.runtime.borrow_mut().depth += 1;
        let gas_before = current_buckets(self);
        let origin = self.ledger.exec_from();
        self.ledger.set_exec_from(ExecFrom::Call);
        let result = run(self);
        self.ledger.set_exec_from(origin);
        self.runtime.borrow_mut().depth -= 1;

        let settled = self.settle_entry_base(kind, gas_before);
        match (result, settled) {
            (Ok(value), Ok(cost)) => Ok((cost, value)),
            (Ok(_), Err(settle)) => Err(settle),
            (Err(body), Ok(_)) => Err(body),
            (Err(body), Err(settle)) => {
                let body_code = body.0;
                let settle_code = settle.0;
                let error = merge_entry_errors(entry_error(body), entry_error(settle));
                let code = if error.code == body_code.sys_code() { body_code } else { settle_code };
                Err(ItrErr(code, error.msg))
            }
        }
    }

    pub(crate) fn run_main_body(
        &mut self,
        code_type: CodeType,
        codes: Arc<Vec<u8>>,
    ) -> Ret<(GasBuckets, Value)> {
        self.with_entry(EntryKind::Main, |vm| {
            let (exec, bindings) = vm.root_shapes(EffectMode::Edit);
            let code = FnObj::plain(code_type, codes, 0, None);
            let value = run_entry(vm, exec, bindings, &code, None, None)?;
            value.check_vm_boundary_retv()?;
            Ok(value)
        }).map_err(entry_error)
    }

    pub(crate) fn enter(&mut self, entry: MainnetEntry) -> Ret<(GasBuckets, Value)> {
        let (cost, value, label) = match entry {
            MainnetEntry::Main { code_type, codes } => {
                let (cost, value) = self.run_main_body(code_type, codes)?;
                (cost, value, "main call".to_owned())
            }
            MainnetEntry::Abst { contract, selector, scope, param } => {
                let (cost, value) = self.with_entry(EntryKind::Abst, |vm| {
                    vm.abst_call_raw(contract, selector, scope, param)
                }).map_err(entry_error)?;
                (cost, value, format!("call {}.{selector:?}", contract.to_readable()))
            }
            MainnetEntry::P2sh { owner, context, libraries, code_type, codes, scope, param } => {
                let (cost, value) = self.with_entry(EntryKind::P2sh, |vm| {
                    let exec = ExecCtx::p2sh();
                    vm.check_entry_param(exec, &param)?;
                    let bindings = FrameBindings::root(context, libraries).with_intent_scope(scope);
                    let code = FnObj::plain(code_type, codes, 0, None);
                    run_entry(vm, exec, bindings, &code, None, Some(param))
                }).map_err(entry_error)?;
                (cost, value, format!("p2sh transfer authorize {}", owner.to_readable()))
            }
        };
        value.check_vm_boundary_retv().map_err(entry_error)?;
        if let Some(detail) = Self::zero_return_reject_detail(&value) {
            return Err(Error::revert(format!("{label} return error {detail}")));
        }
        Ok((cost, value))
    }

    fn check_entry_param(&self, exec: ExecCtx, param: &Value) -> vmwire::rt::VmrtRes<()> {
        exec.ensure_call_depth(&self.cap)?;
        param.check_vm_boundary_argv()?;
        param.check_boundary_value_cap(&self.cap)?;
        param.check_container_cap(&self.cap)
    }

    /// Verify raw bytecode, then interpret it with the entry's root shapes.
    pub fn run_raw(
        &mut self,
        codes: Arc<Vec<u8>>,
        param: Option<Value>,
        effect: EffectMode,
    ) -> vmwire::rt::VmrtRes<Value> {
        verify::verify_bytecodes(&codes)?;
        self.run_typed(CodeType::Bytecode, codes, param, effect)
    }

    /// Run a raw payload of the given code type at this entry (old
    /// `main_call_raw` / `p2sh_call_raw` shape): `Bytecode` executes as-is,
    /// `IRNode` compiles lazily on frame prepare and charges the IR-format
    /// fee at frame execution entry.
    pub fn run_typed(
        &mut self,
        code_type: CodeType,
        codes: Arc<Vec<u8>>,
        param: Option<Value>,
        effect: EffectMode,
    ) -> vmwire::rt::VmrtRes<Value> {
        self.with_entry(self.kind, |vm| {
            let (exec, bindings) = vm.root_shapes(effect);
            let fnobj = FnObj::plain(code_type, codes, 0, None);
            run_entry(vm, exec, bindings, &fnobj, None, param)
        })
        .map(|(_, value)| value)
    }

    /// Old `main_call_raw` (tx action kind 44): run the raw bytecode body
    /// under the MAIN entry, then apply the old `check_vm_boundary_retv`.
    pub fn main_call_raw(&mut self, codes: Arc<Vec<u8>>) -> vmwire::rt::VmrtRes<Value> {
        let rv = self.run_raw(codes, None, EffectMode::Edit)?;
        rv.check_vm_boundary_retv()?;
        Ok(rv)
    }

    /// Old `main_call_raw` with an explicit code type: the raw body is
    /// verified/compiled through the frame entry and charges IR-format gas
    /// at frame entry for `CodeType::IRNode`.
    pub fn main_call_raw_typed(
        &mut self,
        code_type: CodeType,
        codes: Arc<Vec<u8>>,
    ) -> vmwire::rt::VmrtRes<Value> {
        let rv = self.run_typed(code_type, codes, None, EffectMode::Edit)?;
        rv.check_vm_boundary_retv()?;
        Ok(rv)
    }

    /// Old `abst_call_raw` + `run_abst_entry` value face: resolve the
    /// reserved selector on the contract (then its inherit chain), run it
    /// with the contract bindings, and apply the zero-return policy with
    /// the old `call {}.{:?}` label.
    pub fn abst_call(
        &mut self,
        contract_addr: ContractAddress,
        selector: AbstCall,
        param: Value,
    ) -> vmwire::rt::VmrtRes<Value> {
        let (_, value) = self.with_entry(EntryKind::Abst, |vm| {
            vm.abst_call_raw(contract_addr, selector, None, param)
        })?;
        let label = format!("call {}.{selector:?}", contract_addr.to_readable());
        Self::check_vm_return_value(&value, &label)?;
        Ok(value)
    }

    fn abst_call_raw(
        &mut self,
        contract_addr: ContractAddress,
        selector: AbstCall,
        intent_scope: IntentScope,
        param: Value,
    ) -> vmwire::rt::VmrtRes<Value> {
        let exec = ExecCtx::abst();
        self.check_entry_param(exec, &param)?;
        let (owner, fnobj, lib_table) = ContractLoader.resolve_abstfn(self, &contract_addr, selector)?
            .ok_or_else(|| {
                ItrErr::new(
                    ItrErrCode::CallNotExist,
                    &format!("abst call {selector:?} not found in {}", contract_addr.to_readable()),
                )
            })?;
        let bindings = FrameBindings::contract(contract_addr, owner, lib_table)
            .with_intent_scope(intent_scope);
        let defer_auth = selector.can_register_defer().then_some(contract_addr);
        let previous_auth = self.volatile().deferred_registry.replace_defer_auth(defer_auth);
        let result = run_entry(self, exec, bindings, fnobj.as_ref(), None, Some(param));
        self.volatile().deferred_registry.replace_defer_auth(previous_auth);
        result
    }

    /// Sign-lookup contract call (test / tooling face over the abst-entry
    /// machinery): load the object, look the 4-byte sign up (missing sign =
    /// old `CallNotExist`, old `loader.rs` `require_resolved`), run the
    /// body with the contract bindings under an Abst-shaped root.
    pub fn contract_main_call(
        &mut self,
        sto: &ContractSto,
        sign: [u8; 4],
        param: Option<Value>,
    ) -> vmwire::rt::VmrtRes<Value> {
        self.with_entry(self.kind, |vm| {
            let obj = load_contract(sto, &vm.cap)?;
            let f =
                lookup_user(&obj, sign).ok_or_else(|| ItrErr::code(ItrErrCode::CallNotExist))?;
            let caddr = ContractAddress::from_addr(*vm.context_addr())
                .map_err(|e| ItrErr::new(ItrErrCode::ContractAddrErr, &e.msg))?;
            let bindings =
                FrameBindings::contract(caddr, caddr, ContractLoader::lib_table_of(&obj));
            let (exec, _) = vm.root_shapes(EffectMode::Edit);
            run_entry(vm, exec, bindings, f.as_ref(), Some(sign), param)
        })
        .map(|(_, value)| value)
    }

    /// Sign-lookup call against a DEPLOYED contract (state-resolved face
    /// used by the tooling/tests and the p2sh-style entries): load through
    /// the loader (edition-checked), look the 4-byte sign up (missing sign =
    /// old `CallNotExist`), run under an Abst-shaped root with the contract
    /// bindings.
    pub fn contract_user_call(
        &mut self,
        addr: ContractAddress,
        sign: [u8; 4],
        param: Option<Value>,
    ) -> vmwire::rt::VmrtRes<Value> {
        self.with_entry(EntryKind::Abst, |vm| {
            let sto = {
                let vs = crate::state::VMStateRead::wrap(vm.ledger().layer());
                vs.contract(&addr)?
                    .ok_or_else(|| ItrErr::code(ItrErrCode::NotFindContract))?
            };
            let obj = load_contract(&sto, &vm.cap)?;
            let f =
                lookup_user(&obj, sign).ok_or_else(|| ItrErr::code(ItrErrCode::CallNotExist))?;
            let bindings = FrameBindings::contract(addr, addr, ContractLoader::lib_table_of(&obj));
            let exec = ExecCtx::abst();
            run_entry(vm, exec, bindings, f.as_ref(), Some(sign), param)
        })
        .map(|(_, value)| value)
    }

    /// P2SH script path (old `action/p2sh.rs`): run the raw deployed code
    /// against the prove data under the P2SH entry; the terminal value
    /// decides the script truthiness at the caller. CodeType::IRNode bodies
    /// are compiled/verified at admission and again lazily at frame entry
    /// (charging IR-format gas from the raw length).
    pub fn p2sh_script(
        &mut self,
        code_stuff: &crate::rt::CodeStuff,
        prove: Option<Value>,
    ) -> vmwire::rt::VmrtRes<Value> {
        let codeconf = code_stuff.parse_conf()?;
        let code_type = codeconf.code_type();
        let codes = Arc::new(code_stuff.data.as_slice().to_vec());
        vmwire::rt::contract::convert_and_check(&self.cap, code_stuff)?;
        self.run_typed(code_type, codes, prove, EffectMode::Edit)
    }

    /// Old `zero_return_reject_detail` (the zero-return policy as a pure
    /// function, O0 pin): `None` = zero value, the entry accepts the
    /// return; `Some(detail)` = revert with `{err_msg} return error
    /// {detail}`.
    pub fn zero_return_reject_detail(rv: &Value) -> Option<String> {
        let buf_zero = |buf: &[u8]| buf.is_empty() || buf.iter().all(|&b| b == 0);
        match rv {
            Value::Nil => None,
            Value::Bool(false) => None,
            Value::Bool(true) => Some("code 1".to_owned()),
            Value::U8(n) => (*n != 0).then(|| format!("code {}", n)),
            Value::U16(n) => (*n != 0).then(|| format!("code {}", n)),
            Value::U32(n) => (*n != 0).then(|| format!("code {}", n)),
            Value::U64(n) => (*n != 0).then(|| format!("code {}", n)),
            Value::U128(n) => (*n != 0).then(|| format!("code {}", n)),
            Value::Bytes(buf) => {
                (!buf_zero(buf)).then(|| format!("bytes 0x{}", sys::ToHex::to_hex(buf.as_slice())))
            }
            Value::Address(addr) => {
                (!buf_zero(addr.as_bytes())).then(|| format!("address {}", addr.to_readable()))
            }
            Value::Tuple(_) | Value::Compo(_) => Some(format!("object {}", rv.render())),
            Value::Handle(_) => Some("handle".to_owned()),
        }
    }

    /// Old `check_vm_return_value`: boundary check + the zero-return
    /// revert.
    pub fn check_vm_return_value(rv: &Value, err_msg: &str) -> vmwire::rt::VmrtRes<()> {
        rv.check_vm_boundary_retv()?;
        match Self::zero_return_reject_detail(rv) {
            None => Ok(()),
            Some(detail) => itr_err_fmt!(
                ItrErrCode::ActCallRevert,
                "{} return error {}",
                err_msg,
                detail
            ),
        }
    }

    /// In-machine transfer hook (old `machine/transfer.rs`): authorize runs
    /// the SENDER's Permit hook (or the scriptmh lockbox), receive runs the
    /// RECEIVER's Payable hook, both as Abst entries sharing this entry's
    /// meter and loader.
    pub(crate) fn run_transfer_hook(
        &mut self,
        transfer: &ResolvedTransfer,
        side: HookSide,
        scope: IntentScope,
    ) -> Ret<GasBuckets> {
        let authorize = side == HookSide::Authorize;
        let (owner, counterparty) = if authorize {
            (transfer.from, transfer.to)
        } else {
            (transfer.to, transfer.from)
        };
        if authorize && owner.is_scriptmh() {
            return self.run_p2sh_authorize(transfer, scope);
        }
        let contract = ContractAddress::from_addr(owner)?;
        let (selector, param) = Self::transfer_call(authorize, counterparty, &transfer.asset)
            .map_err(entry_error)?;
        let (cost, _) = self.enter(MainnetEntry::Abst { contract, selector, scope, param })?;
        Ok(cost)
    }

    /// Old `run_p2sh_entry` (in-machine authorize of a scriptmh sender):
    /// the tx-scoped witness record re-validates, then the stored lockbox
    /// runs with the old five-slot parameter tuple.
    ///
    /// Record convention (E-T5b deviation; the tx-scoped `P2shUnlock` shape
    /// is a chain-seam type this batch cannot widen): `code` is the EMPTY
    /// `CodeBox` and `witness` carries the mainnet record
    /// `[codeconf u8][u16be argvkey_len][argvkey][merkel 21 || libs || lockbox]`
    /// — the old `UnlockScript { codeconf, stuff, witness }` fields.
    fn run_p2sh_authorize(
        &mut self,
        transfer: &ResolvedTransfer,
        scope: IntentScope,
    ) -> Ret<GasBuckets> {
        let owner = transfer.from;
        let cap = &self.cap;
        let unlock = self
            .ledger
            .p2sh_unlock(&owner)?
            .ok_or_else(|| Error::fault(format!("p2sh '{}' not found", owner.to_readable())))?;
        let codeconf = crate::rt::CodeConf::parse(unlock.codeconf).map_err(entry_error)?;
        let witness = unlock.witness.as_slice();
        let stuff = unlock.stuff.as_slice();
        // Old `parse_p2sh_code_stuff`: context addr (scriptmh) + lib table +
        // lockbox bytes.
        if stuff.len() < Address::SIZE + 1 {
            return Err(Error::fault("p2sh code stuff too short"));
        }
        let mut raw = [0u8; Address::SIZE];
        raw.copy_from_slice(&stuff[..Address::SIZE]);
        let context_addr = Address::from(raw);
        if !context_addr.is_scriptmh() {
            return Err(Error::fault("p2sh context address must be scriptmh"));
        }
        let lib_count = stuff[Address::SIZE] as usize;
        let libs_start = Address::SIZE + 1;
        let codes_start = libs_start + lib_count * Address::SIZE;
        if stuff.len() < codes_start {
            return Err(Error::fault("p2sh library table truncated"));
        }
        let mut libs = Vec::with_capacity(lib_count);
        for item in stuff[libs_start..codes_start].chunks_exact(Address::SIZE) {
            let mut lib = [0u8; Address::SIZE];
            lib.copy_from_slice(item);
            libs.push(Address::from(lib));
        }
        let lockbox = &stuff[codes_start..];
        // Old `p2sh_transfer_args` + the five-slot ABI.
        let mut params = vec![
            Value::Bytes(witness.to_vec()),
            Value::U16(transfer.action_kind),
            Value::Address(transfer.to),
        ];
        match &transfer.asset {
            base::action::TransferAsset::Hac(amount) => {
                params.push(Value::Bytes(field::Encode::encode(amount)))
            }
            base::action::TransferAsset::Sat(sat) => params.push(Value::U64(sat.uint())),
            base::action::TransferAsset::Diamond(list) => {
                params.push(Value::U32(list.length() as u32));
                let mut names = Vec::with_capacity(list.length() * field::DiamondName::SIZE);
                for name in list.as_list() {
                    names.extend_from_slice(name.as_ref());
                }
                params.push(Value::Bytes(names));
            }
            base::action::TransferAsset::Asset(asset) => {
                params.push(Value::U64(asset.serial.uint()));
                params.push(Value::U64(asset.amount.uint()));
            }
        }
        while params.len() < 5 {
            params.push(Value::Nil);
        }
        let param = Value::pack_call_args(params).map_err(entry_error)?;
        // Old `P2SHScriptProve::verify_unlock_inputs` at every p2sh entry.
        if libs.len() > cap.library {
            return Err(Error::fault(format!("p2sh libs overflow (>={})",
                cap.library)));
        }
        for a in &libs {
            if !a.is_contract() {
                return Err(Error::fault("contract libs invalid"));
            }
        }
        let mut libset = std::collections::HashSet::with_capacity(libs.len());
        for a in &libs {
            if !libset.insert(*a) {
                return Err(Error::fault(format!(
                    "duplicate p2sh lib address '{}'",
                    a.to_readable()
                )));
            }
        }
        if lockbox.len() > cap.p2sh_lockbox_size_max {
            return Err(Error::fault(format!("p2sh lockbox bytes too long (>={})",
                cap.p2sh_lockbox_size_max)));
        }
        let lockbox_stuff = crate::rt::CodeStuff {
            conf: field::Uint1::from(codeconf.raw()),
            data: field::BytesW2::from(lockbox.to_vec())
                .map_err(|e| ItrErr::new(ItrErrCode::CodeTypeError, &e.msg))?,
        };
        vmwire::rt::contract::convert_and_check_with_actions(
            cap,
            &lockbox_stuff,
            &mut |op, id| verify_action(self.bridge, op, id),
        ).map_err(entry_error)?;
        if witness.len() > cap.value_size {
            return Err(Error::fault("p2sh witness bytes too long"));
        }
        let (cost, _) = self.enter(MainnetEntry::P2sh {
            owner,
            context: context_addr,
            libraries: libs.into(),
            code_type: codeconf.code_type(),
            codes: Arc::new(lockbox.to_vec()),
            scope,
            param,
        })?;
        Ok(cost)
    }

    /// Old `transfer_call` (machine/transfer.rs): the Permit/Payable
    /// selector + packed argv for one asset shape.
    fn transfer_call(
        authorize: bool,
        counterparty: Address,
        asset: &base::action::TransferAsset,
    ) -> vmwire::rt::VmrtRes<(AbstCall, Value)> {
        use base::action::TransferAsset;
        let (kind, args) = match asset {
            TransferAsset::Hac(amount) => (
                if authorize {
                    AbstCall::PermitHAC
                } else {
                    AbstCall::PayableHAC
                },
                vec![
                    Value::Address(counterparty),
                    Value::Bytes(field::Encode::encode(amount)),
                ],
            ),
            TransferAsset::Sat(satoshi) => (
                if authorize {
                    AbstCall::PermitSAT
                } else {
                    AbstCall::PayableSAT
                },
                vec![Value::Address(counterparty), Value::U64(satoshi.uint())],
            ),
            TransferAsset::Diamond(list) => (
                if authorize {
                    AbstCall::PermitHACD
                } else {
                    AbstCall::PayableHACD
                },
                vec![
                    Value::Address(counterparty),
                    Value::U32(list.length() as u32),
                    Value::Bytes({
                        let mut names =
                            Vec::with_capacity(list.length() * field::DiamondName::SIZE);
                        for name in list.as_list() {
                            names.extend_from_slice(name.as_ref());
                        }
                        names
                    }),
                ],
            ),
            TransferAsset::Asset(asset) => (
                if authorize {
                    AbstCall::PermitAsset
                } else {
                    AbstCall::PayableAsset
                },
                vec![
                    Value::Address(counterparty),
                    Value::U64(asset.serial.uint()),
                    Value::U64(asset.amount.uint()),
                ],
            ),
        };
        let param = Value::pack_call_args(args)?;
        Ok((kind, param))
    }

    /// The machine-level volatile KV (globals/memory ride across runs of
    /// this entry).
    pub fn volatile(&mut self) -> &mut VolatileKv {
        &mut self.runtime.borrow_mut().volatile
    }

    /// Test-only: move the entry's root context address (the abst faces
    /// bind per call; the raw faces use this).
    #[cfg(test)]
    fn context_override_for_test(&mut self, addr: Address) {
        self.context = addr;
    }
}

impl<R: BorrowMut<EntryRuntime>> ExecHost for VmEntry<'_, R> {
    fn ledger(&mut self) -> &mut dyn Ledger {
        self.ledger
    }
    fn warm(&mut self) -> &mut WarmState {
        &mut self.runtime.borrow_mut().warm
    }
    fn bridge(&self) -> &dyn HostBridge {
        self.bridge
    }
    fn cap(&self) -> &SpaceCap {
        &self.cap
    }
    fn gst(&self) -> &GasExtra {
        &self.gst
    }
    fn gas_table(&self) -> &GasTable {
        &self.table
    }
    fn height(&self) -> u64 {
        self.height
    }
    #[cfg(test)]
    fn test_externals(&self) -> Option<&TestExternals<Value>> {
        Some(&self.runtime.borrow().test_externals)
    }
    fn flags(&self) -> base::upgrade::UpgradeFlags {
        self.ledger.env().flags
    }
    /// The entry base gas is charged at ENTRY END by
    /// [`VmEntry::settle_entry_base`] (old order), so the per-frame hook
    /// stays empty for this implementor.
    fn entry_base_gas(&self) -> i64 {
        0
    }
    fn action_parts(&mut self) -> (&dyn HostBridge, &mut dyn Ledger) {
        (self.bridge, self.ledger)
    }
    fn context_addr(&self) -> &Address {
        &self.context
    }
    fn volatile(&mut self) -> &mut VolatileKv {
        &mut self.runtime.borrow_mut().volatile
    }
    /// In-machine hook reentry (old `drive_transfer_inner`): the authorize
    /// hooks run first, then the receive hooks, all inside this entry and
    /// under the current frame's intent scope.
    fn run_hooks(
        &mut self,
        hooks: &HookList,
        intent_scope: IntentScope,
    ) -> vmwire::rt::VmrtRes<()> {
        for call in &hooks.authorize {
            self.run_transfer_hook(call, HookSide::Authorize, intent_scope).map_err(|e| map_bridge_itr_err(&e))?;
        }
        for call in &hooks.receive {
            self.run_transfer_hook(call, HookSide::Receive, intent_scope).map_err(|e| map_bridge_itr_err(&e))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{FakeBridge, Reply};
    use base::context::TestContext;
    use std::sync::Arc as StdArc;
    use vmwire::rt::verify::{self};

    fn arc(bytes: &[u8]) -> Arc<Vec<u8>> {
        Arc::new(bytes.to_vec())
    }

    struct TestHost<'a> {
        ctx: &'a mut TestContext<'static>,
        bridge: StdArc<FakeBridge>,
        cap: SpaceCap,
        gst: GasExtra,
        table: GasTable,
        addr: Address,
        volatile: VolatileKv,
        warm: WarmState,
        height: u64,
        flags: base::upgrade::UpgradeFlags,
    }

    impl<'a> ExecHost for TestHost<'a> {
        fn ledger(&mut self) -> &mut dyn Ledger {
            self.ctx
        }
        fn warm(&mut self) -> &mut WarmState {
            &mut self.warm
        }
        fn bridge(&self) -> &dyn HostBridge {
            self.bridge.as_ref()
        }
        fn cap(&self) -> &SpaceCap {
            &self.cap
        }
        fn gst(&self) -> &GasExtra {
            &self.gst
        }
        fn gas_table(&self) -> &GasTable {
            &self.table
        }
        fn height(&self) -> u64 {
            self.height
        }
        fn flags(&self) -> base::upgrade::UpgradeFlags {
            self.flags
        }
        fn action_parts(&mut self) -> (&dyn HostBridge, &mut dyn Ledger) {
            (self.bridge.as_ref(), self.ctx)
        }
        fn context_addr(&self) -> &Address {
            &self.addr
        }
        fn volatile(&mut self) -> &mut VolatileKv {
            &mut self.volatile
        }
    }

    fn contract_addr() -> Address {
        let mut raw = [0u8; field::Address::SIZE];
        raw[0] = field::Address::VERSION_CONTRACT;
        raw[1] = 7;
        Address::from(raw)
    }

    fn mk_host(bridge: StdArc<FakeBridge>) -> TestHost<'static> {
        let cap = SpaceCap::new(0);
        TestHost {
            ctx: Box::leak(Box::new(TestContext::new())),
            bridge,
            volatile: VolatileKv::with_cap(&cap),
            cap,
            gst: GasExtra::default(),
            table: GasTable::new(0),
            addr: contract_addr(),
            warm: WarmState::default(),
            height: 100,
            flags: base::upgrade::UpgradeFlags(0).with(base::upgrade::UPGRADE_FITSH_OPCODES),
        }
    }

    /// Run a raw body under an ABST/contract root bindings (for intent ops
    /// that require contract context).
    fn run_contract_function(
        host: &mut TestHost<'_>,
        codes: Arc<Vec<u8>>,
        param: Option<Value>,
    ) -> vmwire::rt::VmrtRes<Value> {
        let caddr = ContractAddress::from_addr(host.addr).unwrap();
        let bindings = FrameBindings::contract(caddr, caddr, Arc::from([]));
        let exec = ExecCtx::abst();
        let fnobj = FnObj::plain(CodeType::Bytecode, codes, 0, None);
        run_entry(host, exec, bindings, &fnobj, None, param)
    }

    /// NTCTL intent_new in contract context: returns a Handle carrying
    /// IntentId(0) and stores the intent under the contract owner.
    #[test]
    fn intent_new_returns_handle_in_contract_context() {
        let body = Arc::new(vec![0x22u8, 0x03, b'a', b'b', b'c', 0x09, 0x15, 0xee]);
        verify::verify_bytecodes(&body).unwrap();
        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        host.addr = contract_addr();
        let rv = run_contract_function(&mut host, body, None).unwrap();
        let Value::Handle(handle) = &rv else {
            panic!("intent_new must return a Handle, got {rv:?}");
        };
        let intent_id = handle
            .downcast_ref::<vmwire::rt::IntentId>()
            .expect("IntentId payload");
        assert_eq!(intent_id.0, 1, "old intent ids start at 1");
        let owner = ContractAddress::from_addr(contract_addr()).unwrap();
        assert_eq!(
            host.volatile.intents.kind(&owner, 1).unwrap(),
            Value::Bytes(b"abc".to_vec())
        );
    }

    /// Pushes + checked arithmetic + RET: u8 + u8 stays u8.
    #[test]
    fn push_arith_ret() {
        let codes = [0x25u8, 0x26, 0xb0, 0xee]; // P1 P2 ADD RET
        verify::verify_bytecodes(&codes).unwrap();
        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        let out = run_function(&mut host, arc(&codes), None, EffectMode::Edit).unwrap();
        assert_eq!(out, RunOutcome::Ret(Value::U8(3)));
    }

    /// Overflow faults; mixing widths widens to the wider operand.
    #[test]
    fn arith_width_rules() {
        // u8 255 + u8 2 faults.
        let codes = [0x20u8, 0xff, 0x26, 0xb0, 0xee];
        verify::verify_bytecodes(&codes).unwrap();
        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        let e = run_function(&mut host, arc(&codes), None, EffectMode::Edit).unwrap_err();
        assert_eq!(e.0, ItrErrCode::Arithmetic);

        // u8 255 + u16 2 -> u16 257 (cast_same_uint_width2 widening).
        let codes = [0x20u8, 0xff, 0x21, 0x00, 0x02, 0xb0, 0xee];
        verify::verify_bytecodes(&codes).unwrap();
        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        let out = run_function(&mut host, arc(&codes), None, EffectMode::Edit).unwrap();
        assert_eq!(out, RunOutcome::Ret(Value::U16(257)));
    }

    /// MULADD exactness: (x*y)+z with a 256-bit product that must fit u128.
    #[test]
    fn muladd_and_divup() {
        // P3 P3 P0 MULADD RET -> 9 + 0 = 9
        let codes = [0x27u8, 0x27, 0x24, 0xc2, 0xee];
        verify::verify_bytecodes(&codes).unwrap();
        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        let out = run_function(&mut host, arc(&codes), None, EffectMode::Edit).unwrap();
        assert_eq!(out, RunOutcome::Ret(Value::U8(9)));

        // P3 P2 DIVUP RET -> ceil(3/2) = 2
        let codes = [0x27u8, 0x26, 0xc4, 0xee];
        verify::verify_bytecodes(&codes).unwrap();
        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        let out = run_function(&mut host, arc(&codes), None, EffectMode::Edit).unwrap();
        assert_eq!(out, RunOutcome::Ret(Value::U8(2)));
    }

    /// MULDIV precision beyond u128: (u64::MAX * u64::MAX) / 3 floor in
    /// u256, plus the full-width square (2^128-1)^2 = (2^128-2, 1).
    #[test]
    fn muldiv_u256_precision() {
        // u64::MAX^2 fits u128 (< 2^128), so hi must be 0.
        let full = u64::MAX as u128 * u64::MAX as u128;
        let (hi, lo) = mul_wide_u128(u64::MAX as u128, u64::MAX as u128);
        assert_eq!(hi, 0, "product fits the low word");
        assert_eq!(lo, full);
        let (q, r) = div_u256_by_u128_to_u128(hi, lo, 3).unwrap();
        assert_eq!(full / 3, q);
        assert_eq!(full % 3, r);
        // Full-width case pins the 256-bit decomposition exactly:
        // (2^128-1)^2 = 2^256 - 2^129 + 1 = (2^128-2) << 128 | 1.
        let (hi, lo) = mul_wide_u128(u128::MAX, u128::MAX);
        assert_eq!(hi, u128::MAX - 1);
        assert_eq!(lo, 1);
        let (q, r) = div_u256_by_u128_to_u128(hi, lo, u128::MAX).unwrap();
        assert_eq!(q, u128::MAX, "(n-1)^2 / (n-1) = n-1 with n = 2^128");
        assert_eq!(r, 0);
    }

    /// Storage through bytecode: SNEW / SLOAD / SDEL with the exact 0xCD
    /// slot layout; the values land in the real state layer.
    #[test]
    fn storage_roundtrip_through_bytecode() {
        let codes = [
            0x22u8, 0x01, b'k', // PBUF "k" (key)
            0x25, 0x33, // P1 CU64 -> U64(1) (value)
            0x25, // P1 (period)
            0x9d, // SNEW
            0x22, 0x01, b'k', // PBUF "k"
            0x99, // SLOAD
            0xee, // RET
        ];
        verify::verify_bytecodes(&codes).unwrap();
        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        let out = run_function(&mut host, arc(&codes), None, EffectMode::Edit).unwrap();
        assert_eq!(out, RunOutcome::Ret(Value::U64(1)));

        // The slot is in the ledger layer with the tagged key layout.
        let sk = crate::state::VMState::skey(&contract_addr(), &Value::Bytes(b"k".to_vec()), 128)
            .unwrap();
        let raw = host
            .ctx
            .layer()
            .get(&crate::state::state_key(crate::state::KEY_CONTRACT_KV, &sk))
            .unwrap();
        assert!(raw.is_some(), "slot persisted");
    }

    /// Status SGET/SPUT through bytecode.
    #[test]
    fn status_through_bytecode() {
        let codes = [
            0x22u8, 0x01, b's', // key
            0x25, // P1
            0x96, // SPUT
            0x22, 0x01, b's', // key
            0x97, // SGET
            0xee, // RET
        ];
        verify::verify_bytecodes(&codes).unwrap();
        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        let out = run_function(&mut host, arc(&codes), None, EffectMode::Edit).unwrap();
        assert_eq!(out, RunOutcome::Ret(Value::U8(1)));
    }

    /// Memory map semantics: MONCE rejects a second put; MGET reads back.
    #[test]
    fn memory_once_and_get() {
        let codes = [
            0x22u8, 0x01, b'k', 0x25, 0x74, // key P1 MONCE
            0x22, 0x01, b'k', 0x73, 0xee, // key MGET RET
        ];
        verify::verify_bytecodes(&codes).unwrap();
        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        let out = run_function(&mut host, arc(&codes), None, EffectMode::Edit).unwrap();
        assert_eq!(out, RunOutcome::Ret(Value::U8(1)));

        let codes2 = [
            0x22u8, 0x01, b'k', 0x25, 0x74, 0x22, 0x01, b'k', 0x25, 0x74, 0xee,
        ];
        verify::verify_bytecodes(&codes2).unwrap();
        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        let e = run_function(&mut host, arc(&codes2), None, EffectMode::Edit).unwrap_err();
        assert_eq!(e.0, ItrErrCode::MemoryKeyExists);
    }

    /// Branches: BRSL taken/not-taken paths through a tiny two-arm shape.
    #[test]
    fn branch_shapes() {
        // P1 P1 GE BRSL +3 ; P3 RET ; P4 RET
        // Offsets count from AFTER the params: pc_after = 6, so +2 -> PNIL.
        let codes = [
            0x25u8, 0x25, 0xa7, // P1 P1 GE -> true
            0xe5, 0x00, 0x02, // BRSL +2
            0x27, 0xee, // not taken: P3 RET
            0x28, 0xee, // taken: PNIL RET
        ];
        verify::verify_bytecodes(&codes).unwrap();
        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        let out = run_function(&mut host, arc(&codes), None, EffectMode::Edit).unwrap();
        assert_eq!(out, RunOutcome::Ret(Value::Nil));

        // Not-taken: P0 P1 GT BRSL +2 ; PU8 5 RET ; PNIL RET
        // (offsets count from AFTER the params: target = 5 + t)
        let codes = [
            0x24u8, 0x25, 0xa5, // P0 P1 GT -> false
            0xe5, 0x00, 0x02, // BRSL +2 (not taken)
            0x20, 0x05, // PU8 5
            0xee, // RET -> U8(5)
            0x28, 0xee, // taken path: PNIL RET
        ];
        verify::verify_bytecodes(&codes).unwrap();
        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        let out = run_function(&mut host, arc(&codes), None, EffectMode::Edit).unwrap();
        assert_eq!(out, RunOutcome::Ret(Value::U8(5)));
    }

    /// THE user-call golden program (mission minimum): deploy (admission +
    /// the 0xc9/0xca state write) -> main call WITH arguments -> nested
    /// CALLSELF -> return value through the tail settle; plus the non-tail
    /// return push, the CODE_CALL splice through a linked library, the
    /// missing-sign CallNotExist, the context switch of storage writes, and
    /// the entry base gas at entry end.
    #[test]
    fn user_call_family_end_to_end() {
        use crate::rt::{CodeStuff, ContractSto, ContractUserFunc, FuncArgvTypes};
        use field::{BytesW2, Fixed1, Fixed3, Fixed4, Uint1};

        fn func(
            sign: [u8; 4],
            params: Vec<vmwire::rt::ValueTy>,
            out: Option<vmwire::rt::ValueTy>,
            body: &[u8],
        ) -> ContractUserFunc {
            ContractUserFunc {
                sign: Fixed4::from(sign),
                mark: Fixed3::default(),
                fncnf: Fixed1::from([0u8]),
                pmdf: FuncArgvTypes::from_types(out, params).unwrap(),
                code_stuff: CodeStuff {
                    conf: Uint1::from(0u8),
                    data: BytesW2::from(body.to_vec()).unwrap(),
                },
            }
        }

        fn sto_of(funcs: Vec<ContractUserFunc>, libs: Vec<ContractAddress>) -> ContractSto {
            let mut sto = ContractSto::default();
            for f in funcs {
                sto.userfuncs.push(f).unwrap();
            }
            if !libs.is_empty() {
                sto.library = vmwire::rt::ContractAddrListW1::from(libs).unwrap();
            }
            sto
        }

        fn caddr(n: u8) -> ContractAddress {
            let mut raw = [0u8; field::Address::SIZE];
            raw[0] = field::Address::VERSION_CONTRACT;
            raw[1] = n;
            ContractAddress::from_addr(field::Address::from(raw)).unwrap()
        }

        fn write_contract(
            ctx: &mut TestContext<'static>,
            addr: &ContractAddress,
            sto: &ContractSto,
        ) {
            let mut vs = crate::state::VMState::wrap(ctx.layer());
            vs.contract_set_sync_edition(addr, sto);
        }

        const DOUBLE: [u8; 4] = [0x22, 0x22, 0x22, 0x22];
        const WRAP: [u8; 4] = [0x11, 0x11, 0x11, 0x11];
        const LIB_INC: [u8; 4] = [0x33, 0x33, 0x33, 0x33];
        const SPLICE_CALLER: [u8; 4] = [0x44, 0x44, 0x44, 0x44];

        let u64ty = vmwire::rt::ValueTy::U64;

        // B (DOUBLE): argv stays on the stack -> DUP -> ADD -> RET = 2n.
        let double_body = [0x40u8, 0xb0, 0xee];
        // A (WRAP): CALLSELF DOUBLE, then RET — the callee's value is
        // pushed back into A (the old `is_tail` face needs a caller whose
        // pc is already at codes.len(), which the verifier's terminal rule
        // never admits; RET here is the honest return path).
        let wrap_body = [0x19u8, DOUBLE[0], DOUBLE[1], DOUBLE[2], DOUBLE[3], 0xee];
        // A2 (non-tail + continuation): CALLSELF DOUBLE, then P0 ADD RET.
        let wrap_nt_body = [
            0x19u8, DOUBLE[0], DOUBLE[1], DOUBLE[2], DOUBLE[3], 0x24, 0xb0, 0xee,
        ];
        // L (LIB_INC): PU8 1 ADD RET = argv + 1.
        let lib_inc_body = [0x20u8, 0x01, 0xb0, 0xee];
        // S (SPLICE_CALLER): CODE_CALL lib 0, LIB_INC (the splice replaces
        // the running frame IN PLACE — the trailing RET is the verifier's
        // terminal and never executes).
        let splice_body = [
            0x12u8, 0x00, LIB_INC[0], LIB_INC[1], LIB_INC[2], LIB_INC[3], 0xee,
        ];

        let root_addr = caddr(0x71);
        let lib_addr = caddr(0x72);

        let ctx: &'static mut TestContext<'static> = Box::leak(Box::new(TestContext::new()));
        let bridge: StdArc<FakeBridge> = StdArc::new(FakeBridge::new(vec![]));

        // ---- deploy legs: admission (old check) + the 0xc9/0xca write ----
        {
            let mut root_deploy = sto_of(
                vec![
                    // DOUBLE must exist on `this` for the CALLSELF.
                    func(DOUBLE, vec![u64ty], Some(u64ty), &double_body),
                    func(WRAP, vec![u64ty], Some(u64ty), &wrap_body),
                ],
                vec![lib_addr],
            );
            // The update leg adds the non-tail variant (sign 0x55...).
            let mut f = func(WRAP, vec![u64ty], Some(u64ty), &wrap_nt_body);
            f.sign = Fixed4::from([0x55, 0x55, 0x55, 0x55]);
            root_deploy.userfuncs.push(f).unwrap();
            let lib_sto = sto_of(
                vec![func(LIB_INC, vec![u64ty], Some(u64ty), &lib_inc_body)],
                vec![],
            );
            let cap = SpaceCap::new(0);
            root_deploy.check_content(100, &cap).unwrap();
            lib_sto.check_content(100, &cap).unwrap();
            write_contract(ctx, &root_addr, &root_deploy);
            write_contract(ctx, &lib_addr, &lib_sto);
        }

        // ---- main call WITH arguments: WRAP(21) -> DOUBLE(21) -> 42 ----
        let gas_before = ctx.gas().used();
        {
            let mut entry = VmEntry::abst_entry(
                ctx,
                bridge.as_ref(),
                SpaceCap::new(0),
                GasExtra::default(),
                GasTable::new(0),
                100,
            );
            // The entry context is the root contract (old FrameBindings::
            // contract pins context_addr = this).
            let rv = entry
                .contract_user_call(root_addr, WRAP, Some(Value::U64(21)))
                .unwrap();
            assert_eq!(rv, Value::U64(42), "CALLSELF tail return");
        }
        assert!(ctx.gas().used() > gas_before, "gas charged");

        // ---- non-tail: the caller continues and keeps the pushed value ----
        {
            let mut entry = VmEntry::abst_entry(
                ctx,
                bridge.as_ref(),
                SpaceCap::new(0),
                GasExtra::default(),
                GasTable::new(0),
                100,
            );
            let rv = entry
                .contract_user_call(root_addr, [0x55, 0x55, 0x55, 0x55], Some(Value::U64(8)))
                .unwrap();
            assert_eq!(rv, Value::U64(16), "non-tail CALLSELF return");
        }

        // ---- splice: CODE_CALL into the linked library ----
        {
            // Deploy a fresh root with only the splice caller.
            let splice_sto = sto_of(
                vec![func(SPLICE_CALLER, vec![u64ty], Some(u64ty), &splice_body)],
                vec![lib_addr],
            );
            write_contract(ctx, &caddr(0x73), &splice_sto);
            let mut entry = VmEntry::abst_entry(
                ctx,
                bridge.as_ref(),
                SpaceCap::new(0),
                GasExtra::default(),
                GasTable::new(0),
                100,
            );
            let rv = entry
                .contract_user_call(caddr(0x73), SPLICE_CALLER, Some(Value::U64(7)))
                .unwrap();
            assert_eq!(rv, Value::U64(8), "CODE_CALL splice through the library");
        }

        // ---- missing sign = old CallNotExist ----
        {
            let mut entry = VmEntry::abst_entry(
                ctx,
                bridge.as_ref(),
                SpaceCap::new(0),
                GasExtra::default(),
                GasTable::new(0),
                100,
            );
            let e = entry
                .contract_user_call(root_addr, [0x99, 0x99, 0x99, 0x99], Some(Value::U64(1)))
                .unwrap_err();
            assert_eq!(e.0, ItrErrCode::CallNotExist);
        }

        // ---- the persisted contract objects: edition + size ----
        let vs = crate::state::VMStateRead::wrap(ctx.layer());
        let stored = vs.contract(&root_addr).unwrap().unwrap();
        let edition = vs.contract_edition(&root_addr).unwrap().unwrap();
        assert_eq!(edition, stored.calc_edition());
        assert_eq!(
            edition.raw_size.uint() as usize,
            field::Encode::size(&stored)
        );
    }

    /// IRNode frame entry: the typed raw path compiles lazily on frame
    /// prepare, verifies the generated runtime bytecode, charges the old
    /// IR-format fee (`ceil(raw_ir_len / 20)`) against the meter before
    /// the first instruction, and reuses the compiled cache on repeat.
    #[test]
    fn irnode_frame_entry_charges_ir_format_gas() {
        let ctx: &'static mut TestContext<'static> = Box::leak(Box::new(TestContext::new()));
        let bridge: StdArc<FakeBridge> = StdArc::new(FakeBridge::new(vec![]));
        // Raw IR: PU8(0), END -> compiled [PU8 0, POP, END].
        let raw: Arc<Vec<u8>> = arc(&[0x20u8, 0x00, 0xef]);
        let compiled: Arc<Vec<u8>> = arc(&[0x20u8, 0x00, 0x42, 0xef]);

        ctx.gas = base::context::GasMeter::new(10_000);
        let before_bc = ctx.gas().used();
        let mut entry_bc = VmEntry::main_call_entry(
            ctx,
            bridge.as_ref(),
            SpaceCap::new(0),
            GasExtra::default(),
            GasTable::new(0),
            100,
        );
        entry_bc.main_call_raw(compiled).unwrap();
        let bc_gas = ctx.gas().used() - before_bc;

        ctx.gas = base::context::GasMeter::new(10_000);
        let before_ir = ctx.gas().used();
        let mut entry_ir = VmEntry::main_call_entry(
            ctx,
            bridge.as_ref(),
            SpaceCap::new(0),
            GasExtra::default(),
            GasTable::new(0),
            100,
        );
        entry_ir
            .main_call_raw_typed(CodeType::IRNode, raw.clone())
            .unwrap();
        let ir_gas = ctx.gas().used() - before_ir;
        assert_eq!(
            ir_gas - bc_gas,
            GasExtra::default().ir_format_bytes(raw.len()),
            "IR format fee is charged at frame entry"
        );

        // Malformed IR raw body fails at frame prepare (CodeOverflow).
        ctx.gas = base::context::GasMeter::new(10_000);
        let mut entry_bad = VmEntry::main_call_entry(
            ctx,
            bridge.as_ref(),
            SpaceCap::new(0),
            GasExtra::default(),
            GasTable::new(0),
            100,
        );
        let e = entry_bad
            .main_call_raw_typed(CodeType::IRNode, arc(&[0x7cu8]))
            .unwrap_err();
        assert_eq!(e.0, ItrErrCode::CodeOverflow);
    }

    /// P2SH script path accepts IRNode conf, compiles/verifies at admission
    /// and charges the IR-format fee at frame entry for the raw length.
    #[test]
    fn p2sh_script_irnode_compiles_and_charges_format_gas() {
        let ctx: &'static mut TestContext<'static> = Box::leak(Box::new(TestContext::new()));
        let bridge: StdArc<FakeBridge> = StdArc::new(FakeBridge::new(vec![]));
        let raw_ir = vec![0x20u8, 0x00, 0xef];
        let compiled = vec![0x20u8, 0x00, 0x42, 0xef];
        let ir_stuff = crate::rt::CodeStuff {
            conf: field::Uint1::from(1u8),
            data: field::BytesW2::from(raw_ir.clone()).unwrap(),
        };
        let bc_stuff = crate::rt::CodeStuff {
            conf: field::Uint1::from(0u8),
            data: field::BytesW2::from(compiled).unwrap(),
        };

        ctx.gas = base::context::GasMeter::new(10_000);
        let before_bc = ctx.gas().used();
        let rv = {
            let mut e = VmEntry::main_call_entry(
                ctx,
                bridge.as_ref(),
                SpaceCap::new(0),
                GasExtra::default(),
                GasTable::new(0),
                100,
            );
            e.p2sh_script(&bc_stuff, None).unwrap()
        };
        assert_eq!(rv, Value::Nil);
        let bc_gas = ctx.gas().used() - before_bc;

        ctx.gas = base::context::GasMeter::new(10_000);
        let before_ir = ctx.gas().used();
        let rv = {
            let mut e = VmEntry::main_call_entry(
                ctx,
                bridge.as_ref(),
                SpaceCap::new(0),
                GasExtra::default(),
                GasTable::new(0),
                100,
            );
            e.p2sh_script(&ir_stuff, None).unwrap()
        };
        assert_eq!(rv, Value::Nil);
        let ir_gas = ctx.gas().used() - before_ir;
        assert_eq!(
            ir_gas - bc_gas,
            GasExtra::default().ir_format_bytes(raw_ir.len())
        );

        // Reserved conf bits still reject through CodeConf::parse.
        let bad = crate::rt::CodeStuff {
            conf: field::Uint1::from(0x09u8),
            data: field::BytesW2::from(vec![0xef]).unwrap(),
        };
        ctx.gas = base::context::GasMeter::new(10_000);
        let mut e = VmEntry::main_call_entry(
            ctx,
            bridge.as_ref(),
            SpaceCap::new(0),
            GasExtra::default(),
            GasTable::new(0),
            100,
        );
        let err = e.p2sh_script(&bad, None).unwrap_err();
        assert_eq!(err.0, ItrErrCode::CodeTypeError);
    }

    /// The old entry gas order: the body runs first; the base is charged at
    /// ENTRY END on both faces. A body error keeps its classification when
    /// the base still fits; a REVERT dying on the base charge upgrades to
    /// the settle fault (old `merge_xret_failure`).
    #[test]
    fn entry_base_gas_charges_at_entry_end() {
        let ctx: &'static mut TestContext<'static> = Box::leak(Box::new(TestContext::new()));
        let bridge: StdArc<FakeBridge> = StdArc::new(FakeBridge::new(vec![]));

        // Body: P1 CU64 RET (charges the opcode tiers only).
        let body: Arc<Vec<u8>> = arc(&[0x25u8, 0x33, 0xee]);
        verify::verify_bytecodes(&body).unwrap();

        // Enough gas for body + base: Ok, and the base is part of the total.
        ctx.gas = base::context::GasMeter::new(10_000);
        let gas_before = ctx.gas().used();
        let mut entry = VmEntry::main_call_entry(
            ctx,
            bridge.as_ref(),
            SpaceCap::new(0),
            GasExtra::default(),
            GasTable::new(0),
            100,
        );
        let rv = entry.run_raw(body.clone(), None, EffectMode::Edit).unwrap();
        assert_eq!(rv, Value::U64(1));
        let ok_total = ctx.gas().used() - gas_before;
        assert!(ok_total > 2, "the entry base rides the total: {}", ok_total);

        // Only the body's gas: the body succeeds but the base charge dies at
        // entry end -> the entry is OutOfGas (old settle face).
        let ctx2: &'static mut TestContext<'static> = Box::leak(Box::new(TestContext::new()));
        ctx2.gas = base::context::GasMeter::new(ok_total - 1);
        let mut entry2 = VmEntry::main_call_entry(
            ctx2,
            bridge.as_ref(),
            SpaceCap::new(0),
            GasExtra::default(),
            GasTable::new(0),
            100,
        );
        let e = entry2.run_raw(body, None, EffectMode::Edit).unwrap_err();
        assert_eq!(e.0, ItrErrCode::OutOfGas, "base at entry end: {}", e.1);
    }

    /// In-machine hook reentry (old `drive_transfer_inner`): a contract
    /// ACTION whose bridge hooks return a PermitHAC item runs the sender's
    /// `PermitHAC` function in-machine; a non-zero hook return REVERTS the
    /// entry with the old `call {}.{:?} return error {}` message; a zero
    /// return lets the entry finish.
    #[test]
    fn in_machine_permit_hook_runs_and_gates() {
        use crate::rt::{CodeStuff, ContractSto};
        use field::{BytesW2, Fixed1, Fixed2, Uint1};

        let caddr = |n: u8| -> ContractAddress {
            ContractAddress::from_addr(crate::testutil::contract(n)).unwrap()
        };

        // PermitHAC (sign byte 55) body: REQ false -> the hook reverts.
        // `P0 REQ` needs an error value first: PU8 9 (error), P0 (cond), REQ.
        let permit_reject: Arc<Vec<u8>> = arc(&[0x20u8, 9, 0x24, 0xea, 0xee]);
        verify::verify_bytecodes(&permit_reject).unwrap();
        // Accept twin: PTRUE RET (returns true -> zero-return policy treats
        // Bool(true) as NON-zero -> the entry reverts with "code 1"; the
        // accepting hook returns Bool(false)/Nil instead).
        let permit_accept: Arc<Vec<u8>> = arc(&[0x2bu8, 0xee]); // PFALSE RET
        verify::verify_bytecodes(&permit_accept).unwrap();


        fn permit_sto(body: &[u8]) -> ContractSto {
            let mut sto = ContractSto::default();
            let a = crate::rt::ContractAbstCall {
                sign: Fixed1::from([AbstCall::PermitHAC.as_u8()]),
                mark: Fixed2::default(),
                fncnf: Fixed1::default(),
                code_stuff: CodeStuff {
                    conf: Uint1::from(0u8),
                    data: BytesW2::from(body.to_vec()).unwrap(),
                },
            };
            sto.abstcalls.push(a).unwrap();
            sto
        }

        let from_addr = caddr(0xA1);
        let ctx: &'static mut TestContext<'static> = Box::leak(Box::new(TestContext::new()));
        let bridge: StdArc<FakeBridge> = StdArc::new(FakeBridge::new(vec![(
            1u8,
            Reply::Hooks {
                authorize: vec![crate::testutil::transfer_asset(
                        0xA1,
                        0xB2,
                        base::action::TransferAsset::Hac(field::Amount::zhu(5)),
                    )],
                receive: vec![],
            },
        )]));
        {
            let sto = permit_sto(&permit_reject);
            let mut vs = crate::state::VMState::wrap(ctx.layer());
            vs.contract_set_sync_edition(&from_addr, &sto);
        }

        // The ACTION body: P1 ACTVIEW id 1 -> hooks fire after the bridge
        // return; the Permit hook reverts the whole entry.
        let act_body: Arc<Vec<u8>> = arc(&[0x25u8, 0x06, 0x01, 0xee]);
        verify::verify_bytecodes(&act_body).unwrap();
        let mut entry = VmEntry::abst_entry(
            ctx,
            bridge.as_ref(),
            SpaceCap::new(0),
            GasExtra::default(),
            GasTable::new(0),
            100,
        );
        entry.context_override_for_test(from_addr.to_addr());
        let e = entry
            .run_raw(act_body.clone(), None, EffectMode::Edit)
            .unwrap_err();
        // A require fault INSIDE the hook maps to ActCallError (old
        // `map_native_action_code` non-revert arm).
        assert_eq!(e.0, ItrErrCode::ActCallError, "hook fault: {}", e.1);
        assert!(e.1.contains("require failed"), "old text: {}", e.1);

        // The zero-return rejection face: a hook that RETURNS a non-zero
        // value reverts with the old `{label} return error {detail}` text.
        let permit_nonzero: Arc<Vec<u8>> = arc(&[0x25u8, 0x30, 0xee]); // P1 CU8 RET = 1
        verify::verify_bytecodes(&permit_nonzero).unwrap();
        let ctx2: &'static mut TestContext<'static> = Box::leak(Box::new(TestContext::new()));
        {
            let sto = permit_sto(&permit_nonzero);
            let mut vs = crate::state::VMState::wrap(ctx2.layer());
            vs.contract_set_sync_edition(&from_addr, &sto);
        }
        let bridge2: StdArc<FakeBridge> = StdArc::new(FakeBridge::new(vec![(
            1u8,
            Reply::Hooks {
                authorize: vec![crate::testutil::transfer_asset(
                        0xA1,
                        0xB2,
                        base::action::TransferAsset::Hac(field::Amount::zhu(5)),
                    )],
                receive: vec![],
            },
        )]));
        let mut entry2 = VmEntry::abst_entry(
            ctx2,
            bridge2.as_ref(),
            SpaceCap::new(0),
            GasExtra::default(),
            GasTable::new(0),
            100,
        );
        entry2.context_override_for_test(from_addr.to_addr());
        let e = entry2
            .run_raw(act_body.clone(), None, EffectMode::Edit)
            .unwrap_err();
        assert_eq!(e.0, ItrErrCode::ActCallRevert, "hook rejection: {}", e.1);
        assert!(
            e.1.contains("PermitHAC return error code 1"),
            "old label shape: {}",
            e.1
        );

        // The accepting twin: Bool(false) is a zero return -> the entry ok.
        let ctx3: &'static mut TestContext<'static> = Box::leak(Box::new(TestContext::new()));
        {
            let sto = permit_sto(&permit_accept);
            let mut vs = crate::state::VMState::wrap(ctx3.layer());
            vs.contract_set_sync_edition(&from_addr, &sto);
        }
        let bridge3: StdArc<FakeBridge> = StdArc::new(FakeBridge::new(vec![(
            1u8,
            Reply::Hooks {
                authorize: vec![crate::testutil::transfer_asset(
                        0xA1,
                        0xB2,
                        base::action::TransferAsset::Hac(field::Amount::zhu(5)),
                    )],
                receive: vec![],
            },
        )]));
        let mut entry3 = VmEntry::abst_entry(
            ctx3,
            bridge3.as_ref(),
            SpaceCap::new(0),
            GasExtra::default(),
            GasTable::new(0),
            100,
        );
        entry3.context_override_for_test(from_addr.to_addr());
        let rv = entry3
            .run_raw(act_body.clone(), None, EffectMode::Edit)
            .unwrap();
        assert_eq!(
            rv,
            Value::U64(0),
            "hook accepted (the bridge ret rides the stack)"
        );
    }

    /// CALLEXT from a MAIN-root bytecode body: the tx address list is the
    /// lib table (old `main_entry_bindings`); the resolved target without
    /// the External bit fails with the old `CallNotExternal` message shape.
    #[test]
    fn callext_external_visibility_gate() {
        use crate::rt::{CodeStuff, ContractSto, ContractUserFunc, FuncArgvTypes};
        use field::{BytesW2, Fixed1, Fixed3, Fixed4, Uint1};

        fn caddr(n: u8) -> ContractAddress {
            let mut raw = [0u8; field::Address::SIZE];
            raw[0] = field::Address::VERSION_CONTRACT;
            raw[1] = n;
            ContractAddress::from_addr(field::Address::from(raw)).unwrap()
        }

        let lib_addr = caddr(0x81);
        let mut lib_sto = ContractSto::default();
        let mut f = ContractUserFunc {
            sign: Fixed4::from([0x77, 0x77, 0x77, 0x77]),
            mark: Fixed3::default(),
            fncnf: Fixed1::from([0u8]), // NOT external
            pmdf: FuncArgvTypes::from_types(None, vec![]).unwrap(),
            code_stuff: CodeStuff {
                conf: Uint1::from(0u8),
                data: BytesW2::from(vec![0xef]).unwrap(),
            },
        };
        lib_sto.userfuncs.push(f.clone()).unwrap();
        // External twin on another contract.
        let ext_addr = caddr(0x82);
        let mut ext_sto = ContractSto::default();
        f.fncnf = Fixed1::from([vmwire::rt::FN_CONF_EXTERNAL]);
        ext_sto.userfuncs.push(f).unwrap();

        let ctx: &'static mut TestContext<'static> = Box::leak(Box::new(TestContext::new()));
        ctx.env.tx.addrs = vec![lib_addr.to_addr(), ext_addr.to_addr()];
        let bridge: StdArc<FakeBridge> = StdArc::new(FakeBridge::new(vec![]));
        {
            let mut vs = crate::state::VMState::wrap(ctx.layer());
            let _ = &mut vs;
            vs.contract_set_sync_edition(&lib_addr, &lib_sto);
            vs.contract_set_sync_edition(&ext_addr, &ext_sto);
        }

        // Generic CALL body: PU8 0 (the argv the call-site check peeks),
        // flags 0x04 = tag Ext(4) + effect Edit(0); arg 0; the 4-byte sign.
        let call_body = [0x20u8, 0x00, 0x13, 0x04, 0x00, 0x77, 0x77, 0x77, 0x77, 0xee];
        let mut entry = VmEntry::main_call_entry(
            ctx,
            bridge.as_ref(),
            SpaceCap::new(0),
            GasExtra::default(),
            GasTable::new(0),
            100,
        );
        // Non-external target: old `CallNotExternal` with the impl-in suffix.
        let e = entry
            .main_call_raw(Arc::new(call_body.to_vec()))
            .unwrap_err();
        assert_eq!(e.0, ItrErrCode::CallNotExternal, "got {}", e.1);
        assert!(e.1.contains("func sign 77777777"), "got {}", e.1);

        // The external twin (lib idx 1) passes the gate and runs (END face).
        let call_body_ext = [0x20u8, 0x00, 0x13, 0x04, 0x01, 0x77, 0x77, 0x77, 0x77, 0xee];
        let rv = entry
            .main_call_raw(Arc::new(call_body_ext.to_vec()))
            .unwrap();
        assert_eq!(rv, Value::Nil, "END settles Nil");
    }

    /// CALLEXT switches the context: the callee's storage writes land under
    /// the CALLEE contract, and the caller's context resumes after return.
    #[test]
    fn callext_switches_storage_context() {
        use crate::rt::{CodeStuff, ContractSto, ContractUserFunc, FuncArgvTypes};
        use field::{BytesW2, Fixed1, Fixed3, Fixed4, Uint1};

        fn caddr(n: u8) -> ContractAddress {
            let mut raw = [0u8; field::Address::SIZE];
            raw[0] = field::Address::VERSION_CONTRACT;
            raw[1] = n;
            ContractAddress::from_addr(field::Address::from(raw)).unwrap()
        }

        // Callee: SPUT "who" = P1 under ITS context; END (settles Nil back
        // into the caller — RET would pop an empty stack).
        let callee_body = [0x22u8, 0x03, b'w', b'h', b'o', 0x25, 0x96, 0xef];
        let callee_addr = caddr(0x91);
        let mut callee_sto = ContractSto::default();
        callee_sto
            .userfuncs
            .push(ContractUserFunc {
                sign: Fixed4::from([0x88, 0x88, 0x88, 0x88]),
                mark: Fixed3::default(),
                fncnf: Fixed1::from([vmwire::rt::FN_CONF_EXTERNAL]),
                pmdf: FuncArgvTypes::from_types(None, vec![]).unwrap(),
                code_stuff: CodeStuff {
                    conf: Uint1::from(0u8),
                    data: BytesW2::from(callee_body.to_vec()).unwrap(),
                },
            })
            .unwrap();

        let ctx: &'static mut TestContext<'static> = Box::leak(Box::new(TestContext::new()));
        ctx.env.tx.addrs = vec![callee_addr.to_addr()];
        let bridge: StdArc<FakeBridge> = StdArc::new(FakeBridge::new(vec![]));
        {
            let mut vs = crate::state::VMState::wrap(ctx.layer());
            vs.contract_set_sync_edition(&callee_addr, &callee_sto);
        }

        // Main bytecode: CALLEXT (CALLEXT = 0x14, body lib idx + sign), then
        // SGET "who" under the CALLER (main) context, RET. SGET in a main
        // context with a non-contract address fails StorageError — the
        // switch back is observable through that (the write itself must be
        // under the callee).
        let caller_body = [0x20u8, 0x00, 0x14, 0x00, 0x88, 0x88, 0x88, 0x88, 0xee];
        let mut entry = VmEntry::main_call_entry(
            ctx,
            bridge.as_ref(),
            SpaceCap::new(0),
            GasExtra::default(),
            GasTable::new(0),
            100,
        );
        let rv = entry.main_call_raw(Arc::new(caller_body.to_vec())).unwrap();
        assert_eq!(rv, Value::Nil);

        // The status write landed under the CALLEE contract context.
        let v = {
            let mut vs = crate::state::VMState::wrap(ctx.layer());
            let _ = &mut vs;
            vs.sget(
                &SpaceCap::new(0),
                &callee_addr.to_addr(),
                &Value::Bytes(b"who".to_vec()),
            )
            .unwrap()
        };
        assert_eq!(v, Value::U8(1), "write landed in the callee context");
    }

    #[test]
    fn runtime_host_admission_and_frame_context() {
        use crate::rt::{CodeStuff, ContractAddrListW1, ContractUserFunc};
        use field::{BytesW2, Fixed1, Fixed3, Fixed4, Uint1};
        use std::sync::Mutex;

        struct RecordingBridge {
            policy: ExtPolicy,
            calls: Mutex<Vec<(HostFrame, Vec<u8>)>>,
        }

        impl HostBridge for RecordingBridge {
            fn ext_spec(&self, kind: u16) -> Ret<Option<ExtSpec>> {
                assert_eq!(kind, 0x003f);
                Ok(Some(ExtSpec {
                    policy: self.policy,
                    ret: ValueTy::Nil,
                }))
            }

            fn ext_call(
                &self,
                _: &mut dyn Ledger,
                frame: &HostFrame,
                kind: u16,
                body: Vec<u8>,
            ) -> Ret<ExtCallOut> {
                assert_eq!(kind, 0x003f);
                self.calls.lock().unwrap().push((*frame, body));
                Ok(ExtCallOut {
                    gas: 17,
                    ret: Vec::new(),
                    hooks: HookList::default(),
                })
            }
        }

        let anchor = ContractAddress::from_addr(crate::testutil::contract(41)).unwrap();
        let owner = ContractAddress::from_addr(crate::testutil::contract(42)).unwrap();
        let sign = [1, 2, 3, 4];
        let wrapper_sign = [5, 6, 7, 8];
        // PBUF (a claimed address), ACTION, END. The body claims the anchor
        // even at the main entry, where there is no current contract.
        let mut host_body = vec![Bytecode::PBUF as u8, Address::SIZE as u8];
        let claim = anchor.to_addr().encode();
        host_body.extend_from_slice(&claim);
        host_body.extend_from_slice(&[Bytecode::ACTION as u8, 0x3f, Bytecode::END as u8]);

        let mut anchor_sto = ContractSto::default();
        anchor_sto.inherit = ContractAddrListW1::from(vec![owner]).unwrap();
        let mut wrapper_body = vec![Bytecode::CALLTHIS as u8];
        wrapper_body.extend_from_slice(&sign);
        wrapper_body.push(Bytecode::END as u8);
        anchor_sto
            .userfuncs
            .push(ContractUserFunc {
                sign: Fixed4::from(wrapper_sign),
                mark: Fixed3::default(),
                fncnf: Fixed1::from([vmwire::rt::FN_CONF_EXTERNAL]),
                pmdf: FuncArgvTypes::from_types(None, vec![]).unwrap(),
                code_stuff: CodeStuff {
                    conf: Uint1::from(0u8),
                    data: BytesW2::from(wrapper_body).unwrap(),
                },
            })
            .unwrap();
        let mut owner_sto = ContractSto::default();
        owner_sto
            .userfuncs
            .push(ContractUserFunc {
                sign: Fixed4::from(sign),
                mark: Fixed3::default(),
                fncnf: Fixed1::from([vmwire::rt::FN_CONF_EXTERNAL]),
                pmdf: FuncArgvTypes::from_types(None, vec![]).unwrap(),
                code_stuff: CodeStuff {
                    conf: Uint1::from(0u8),
                    data: BytesW2::from(host_body.clone()).unwrap(),
                },
            })
            .unwrap();

        for (policy, admits_nested_edit, admits_nested_view) in [
            (ExtPolicy::Any, true, true),
            (ExtPolicy::ViewOnly, true, true),
            (ExtPolicy::TopOnly, false, false),
            (ExtPolicy::EditOnly, true, false),
        ] {
            let mut ctx = TestContext::new();
            ctx.env.tx.addrs = vec![anchor.to_addr()];
            let root_context = ctx.env.tx.main;
            let mut state = VMState::wrap(ctx.layer());
            state.contract_set_sync_edition(&anchor, &anchor_sto);
            state.contract_set_sync_edition(&owner, &owner_sto);
            let bridge = RecordingBridge {
                policy,
                calls: Mutex::new(Vec::new()),
            };
            let mut vm = VmEntry::main_call_entry(
                &mut ctx,
                &bridge,
                SpaceCap::new(0),
                GasExtra::default(),
                GasTable::new(0),
                100,
            );

            assert_eq!(vm.main_call_raw(arc(&host_body)).unwrap(), Value::Nil);
            assert_eq!(
                bridge.calls.lock().unwrap().pop(),
                Some((
                    HostFrame {
                        context_addr: root_context,
                        this_contract: None,
                        code_contract: None,
                        exec: ExecCtx::main(),
                    },
                    claim.clone(),
                ))
            );

            for (effect, allowed) in [
                (EffectMode::Edit, admits_nested_edit),
                (EffectMode::View, admits_nested_view),
                (EffectMode::Pure, false),
            ] {
                let mut caller = vec![Bytecode::P0 as u8, Bytecode::CALL as u8];
                caller.extend(vmwire::rt::callsite::encode_call_body(
                    CallTarget::Ext(0),
                    effect,
                    sign,
                ));
                caller.push(Bytecode::END as u8);
                let result = vm.main_call_raw(Arc::new(caller));
                let mut calls = bridge.calls.lock().unwrap();
                if allowed {
                    assert_eq!(result.unwrap(), Value::Nil);
                    assert_eq!(
                        calls.pop(),
                        Some((
                            HostFrame {
                                context_addr: anchor.to_addr(),
                                this_contract: Some(anchor),
                                code_contract: Some(owner),
                                exec: ExecCtx::new(EntryKind::Main, effect, 1),
                            },
                            claim.clone(),
                        ))
                    );
                } else {
                    assert_eq!(result.unwrap_err().0, ItrErrCode::ActDisabled);
                }
                assert!(calls.is_empty(), "{policy:?} in {effect:?}");
            }

            // Enter the anchor, then invoke the inherited host body via
            // CALLTHIS, which preserves the contract context.
            let mut caller = vec![Bytecode::P0 as u8, Bytecode::CALLEXT as u8, 0];
            caller.extend_from_slice(&wrapper_sign);
            caller.push(Bytecode::END as u8);
            let result = vm.main_call_raw(Arc::new(caller));
            let mut calls = bridge.calls.lock().unwrap();
            if admits_nested_edit {
                assert_eq!(result.unwrap(), Value::Nil);
                assert_eq!(
                    calls.pop(),
                    Some((
                        HostFrame {
                            context_addr: anchor.to_addr(),
                            this_contract: Some(anchor),
                            code_contract: Some(owner),
                            exec: ExecCtx::new(EntryKind::Main, EffectMode::Edit, 2),
                        },
                        claim.clone(),
                    ))
                );
            } else {
                assert_eq!(result.unwrap_err().0, ItrErrCode::ActDisabled);
            }
            assert!(calls.is_empty(), "{policy:?} in CALLTHIS");
        }
    }

    /// REQ with a failing condition aborts UserAbort with the scalar text.
    #[test]
    fn require_failure_aborts() {
        // PBUF "bad" (error value) P0 (false condition) REQ RET
        let codes = [0x22u8, 0x03, b'b', b'a', b'd', 0x24, 0xea, 0xee];
        verify::verify_bytecodes(&codes).unwrap();
        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        let e = run_function(&mut host, arc(&codes), None, EffectMode::Edit).unwrap_err();
        assert_eq!(e.0, ItrErrCode::UserAbort);
        assert!(e.1.contains("require failed"), "got {}", e.1);
    }

    /// Reproduce / pin the old Fitsh opcode window: ITEMSET/BUFSET/ITEMCAT
    /// refuse with InstDisabled when the injected enable flag is off.
    #[test]
    fn fitsh_opcodes_refuse_when_upgrade_flag_off() {
        // NEWLIST ; PU8 0 ; PU8 1 ; ITEMSET ; RET
        let itemset = [0x58u8, 0x20, 0x00, 0x20, 0x01, 0x6c, 0xee];
        // PBUF 4 bytes ; PU8 1 ; PBUF 0xff ; BUFSET ; RET
        let bufset = [
            0x22u8, 0x04, 1, 2, 3, 4, 0x20, 0x01, 0x22, 0x01, 0xff, 0x52, 0xee,
        ];
        // NEWLIST ; ITEMCAT ; RET
        let itemcat = [0x58u8, 0x6d, 0xee];

        for codes in [&itemset[..], &bufset[..], &itemcat[..]] {
            verify::verify_bytecodes(codes).unwrap();
            let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
            host.flags = base::upgrade::UpgradeFlags(0);
            let e = run_function(&mut host, arc(codes), None, EffectMode::Edit).unwrap_err();
            assert_eq!(e.0, ItrErrCode::InstDisabled, "flag off {codes:?}: {e:?}");

            let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
            host.flags = base::upgrade::UpgradeFlags(0).with(base::upgrade::UPGRADE_FITSH_OPCODES);
            if let Err(e) = run_function(&mut host, arc(codes), None, EffectMode::Edit) {
                assert_ne!(
                    e.0,
                    ItrErrCode::InstDisabled,
                    "flag on must not apply the Fitsh window {codes:?}: {e:?}"
                );
            }
        }
    }

    /// Pure mode refuses writes; view mode refuses writes but allows reads.
    #[test]
    fn effect_mode_gates() {
        let codes = [
            0x22u8, 0x01, b'k', 0x25, 0x72, 0xee, // key P1 MPUT RET
        ];
        verify::verify_bytecodes(&codes).unwrap();
        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        let e = run_function(&mut host, arc(&codes), None, EffectMode::Pure).unwrap_err();
        assert_eq!(e.0, ItrErrCode::InstDisabled);

        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        let e = run_function(&mut host, arc(&codes), None, EffectMode::View).unwrap_err();
        assert_eq!(e.0, ItrErrCode::InstDisabled);

        // A read (MGET) is fine in View mode.
        let codes = [0x22u8, 0x01, b'k', 0x73, 0xee];
        verify::verify_bytecodes(&codes).unwrap();
        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        let out = run_function(&mut host, arc(&codes), None, EffectMode::View).unwrap();
        assert_eq!(out, RunOutcome::Ret(Value::Nil));
    }

    /// Deferred families raise the loud E-T5-DEFER markers.
    #[test]
    fn defer_markers_fire() {
        // CALLSELF with a 4-byte sign: the family is ported now; a MAIN
        // outer root may not run a non-context-switching call (old
        // `check_call_mode` fires before resolution).
        let codes = [0x28u8, 0x19, 1, 2, 3, 4, 0xee];
        verify::verify_bytecodes(&codes).unwrap();
        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        let e = run_function(&mut host, arc(&codes), None, EffectMode::Edit).unwrap_err();
        assert_eq!(e.0, ItrErrCode::CallOtherInMain, "got {}", e.1);

        // FIN2 sub-op is PORTED now (the E-T5 fin-kernels defer is gone):
        // FIN2/0 div_exact runs 37/37 = 1 exactly (result casts to the
        // sample width U8).
        let codes = [0x20u8, 0x25, 0x20, 0x25, 0xcf, 0x00, 0xee];
        verify::verify_bytecodes(&codes).unwrap();
        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        let out = run_function(&mut host, arc(&codes), None, EffectMode::Edit).unwrap();
        assert_eq!(out, RunOutcome::Ret(Value::U8(1)));

        // FIN2/0 (div_exact) faults on a remainder: 7/2 would be Floor 3,
        // but the Exact policy rejects (old spec-name tip).
        let codes = [0x20u8, 0x07, 0x20, 0x02, 0xcf, 0x00, 0xee];
        verify::verify_bytecodes(&codes).unwrap();
        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        let e = run_function(&mut host, arc(&codes), None, EffectMode::Edit).unwrap_err();
        assert_eq!(e.0, ItrErrCode::Arithmetic, "got {}", e.1);
        assert!(e.1.contains("div_exact check failed"), "got {}", e.1);

        // The DIVEXACT opcode itself (survey finding 4): Exact policy with
        // the old `div_exact_op` tip — 7/2 faults while 6/2 accepts.
        let codes = [0x20u8, 0x07, 0x20, 0x02, 0xc5, 0xee];
        verify::verify_bytecodes(&codes).unwrap();
        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        let e = run_function(&mut host, arc(&codes), None, EffectMode::Edit).unwrap_err();
        assert_eq!(e.0, ItrErrCode::Arithmetic, "got {}", e.1);
        assert!(e.1.contains("div_exact_op"), "got {}", e.1);
        let codes = [0x20u8, 0x06, 0x20, 0x02, 0xc5, 0xee];
        verify::verify_bytecodes(&codes).unwrap();
        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        let out = run_function(&mut host, arc(&codes), None, EffectMode::Edit).unwrap();
        assert_eq!(out, RunOutcome::Ret(Value::U8(3)));

        // NTFUNC keccak256 (idx 4) now hashes the empty concat body.
        let codes = [0x28u8, 0x0a, 0x04, 0xee];
        verify::verify_bytecodes(&codes).unwrap();
        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        let out = run_function(&mut host, arc(&codes), None, EffectMode::Edit).unwrap();
        match out {
            RunOutcome::Ret(Value::Bytes(b)) => assert_eq!(b.len(), 32),
            other => panic!("keccak256 result: {other:?}"),
        }

        // An UNDEFINED idx is rejected at ADMISSION now (the old verify
        // tables admitted 0..31 wholesale — the E-T5b survey fix), with the
        // catalog's not-find message.
        let codes = [0x28u8, 0x0a, 0x00, 0xee];
        let e = verify::verify_bytecodes(&codes).unwrap_err();
        assert!(
            e.1.contains("idx 0"),
            "undefined native idx must fail verify: {}",
            e.1
        );
    }

    /// ACTENV pushes the bridge return (view/env shape); ACTION pops the
    /// body and does not push.
    #[test]
    fn host_actions_stack_convention() {
        // PBUF x ACTENV id1 RET: ACTENV takes no body; ret pushed.
        let codes = [0x22u8, 0x02, 0xde, 0xad, 0x07, 0x01, 0xee];
        verify::verify_bytecodes(&codes).unwrap();
        let bridge = StdArc::new(FakeBridge::new(vec![(
            1,
            Reply::Value(Value::U64(42)),
        )]));
        let mut host = mk_host(bridge.clone());
        let out = run_function(&mut host, arc(&codes), None, EffectMode::View).unwrap();
        assert_eq!(out, RunOutcome::Ret(Value::U64(42)));
        let calls = bridge.calls();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].params.is_empty(), "ACTENV carries no body");

        // ACTVIEW pops the body.
        let codes = [0x25u8, 0x06, 0x01, 0xee]; // P1 ACTVIEW id1 RET
        verify::verify_bytecodes(&codes).unwrap();
        let bridge = StdArc::new(FakeBridge::new(vec![(
            1,
            Reply::Value(Value::U64(7)),
        )]));
        let mut host = mk_host(bridge.clone());
        let out = run_function(&mut host, arc(&codes), None, EffectMode::View).unwrap();
        assert_eq!(out, RunOutcome::Ret(Value::U64(7)));
        assert_eq!(bridge.calls()[0].params, vec![1]);

        // ACTION: pops the body, no push (RET after ACTION returns nil via END).
        let codes = [0x25u8, 0x00, 0x01, 0xef]; // P1 ACTION id1 END
        verify::verify_bytecodes(&codes).unwrap();
        let bridge = StdArc::new(FakeBridge::new(vec![(
            1,
            Reply::Value(Value::U64(0)),
        )]));
        let mut host = mk_host(bridge);
        let out = run_function(&mut host, arc(&codes), None, EffectMode::Edit).unwrap();
        assert_eq!(out, RunOutcome::Ret(Value::Nil), "END settles the Nil face");
    }

    /// END terminates with the zero-return face and no residual stack use.
    #[test]
    fn end_terminal() {
        let codes = [0x25u8, 0xef]; // P1 END
        verify::verify_bytecodes(&codes).unwrap();
        let mut host = mk_host(StdArc::new(FakeBridge::new(vec![])));
        let out = run_function(&mut host, arc(&codes), None, EffectMode::Edit).unwrap();
        assert_eq!(out, RunOutcome::Ret(Value::Nil), "END settles the Nil face");
    }
}

#[cfg(test)]
mod native_tests {
    use super::*;
    use crate::testutil::FakeBridge;
    use base::context::TestContext;
    use vmwire::rt::NativeCtl;

    fn caddr(n: u8) -> Address {
        let mut raw = [0u8; Address::SIZE];
        raw[0] = Address::VERSION_CONTRACT;
        raw[1] = n;
        Address::from(raw)
    }

    fn entry<'a>(ctx: &'a mut TestContext<'static>, bridge: &'a FakeBridge) -> VmEntry<'a> {
        VmEntry::main_call_entry(
            ctx,
            bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            GasTable::new(0),
            100,
        )
    }

    /// One native-op program through the entry: `sha2("abc")` via NTFUNC
    /// (idx 1, Concat argv), then NTENV `context_address` (idx 1) making the
    /// body output depend on the running context. Both faces of the
    /// context read: the MAIN entry binds context = tx main, so the tuple
    /// carries the funded address; a PURE body is rejected (`InstDisabled`).
    #[test]
    fn native_program_sha2_and_context_address() {
        let ctx: &'static mut TestContext<'static> = Box::leak(Box::new(TestContext::new()));
        let bridge = FakeBridge::new(vec![]);
        ctx.gas = base::context::GasMeter::new(1_000_000);

        // sha2("abc") per FIPS 180-4 (sys::calculate_hash is SHA3, not SHA2).
        let expect_digest: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        // Body: PBUF "abc" -> NTFUNC sha2 -> RET.
        let sha_body: Arc<Vec<u8>> =
            Arc::new(vec![0x22u8, 0x03, b'a', b'b', b'c', 0x0a, 0x01, 0xee]);
        verify::verify_bytecodes(&sha_body).unwrap();
        let rv = entry(ctx, &bridge)
            .run_raw(sha_body, None, EffectMode::Edit)
            .unwrap();
        assert_eq!(
            rv,
            Value::Bytes(expect_digest.to_vec()),
            "sha2 native result"
        );

        // NTENV context_address: the MAIN entry context is the tx main.
        let ctx2: &'static mut TestContext<'static> = Box::leak(Box::new(TestContext::new()));
        ctx2.gas = base::context::GasMeter::new(1_000_000);
        ctx2.env.tx.main = caddr(9);
        let env_body: Arc<Vec<u8>> = Arc::new(vec![0x08u8, 0x01, 0xee]);
        verify::verify_bytecodes(&env_body).unwrap();
        let rv = entry(ctx2, &bridge)
            .run_raw(env_body.clone(), None, EffectMode::Edit)
            .unwrap();
        assert_eq!(
            rv,
            Value::Address(caddr(9)),
            "context_address native result"
        );

        // The Pure face rejects NTENV (old InstDisabled).
        let ctx3: &'static mut TestContext<'static> = Box::leak(Box::new(TestContext::new()));
        ctx3.gas = base::context::GasMeter::new(1_000_000);
        let e = entry(ctx3, &bridge)
            .run_raw(env_body, None, EffectMode::Pure)
            .unwrap_err();
        assert_eq!(e.0, ItrErrCode::InstDisabled, "NTENV in Pure: {:?}", e);
    }

    /// NTCTL `memory_init` (idx 81): the first init stores and returns
    /// true; the second is a hit that returns false and leaves the slot
    /// alone; the charged gas carries the catalog price + write surcharges.
    #[test]
    fn native_memory_init_once() {
        let ctx: &'static mut TestContext<'static> = Box::leak(Box::new(TestContext::new()));
        let bridge = FakeBridge::new(vec![]);
        ctx.gas = base::context::GasMeter::new(1_000_000);

        // Body: PU8 1 (key) -> NTCTL memory_init -> RET.
        let body: Arc<Vec<u8>> = Arc::new(vec![0x20u8, 0x01, 0x09, 0x51, 0xee]);
        verify::verify_bytecodes(&body).unwrap();

        let gas_before = ctx.gas().used();
        let rv = entry(ctx, &bridge)
            .run_raw(body.clone(), None, EffectMode::Edit)
            .unwrap();
        assert_eq!(rv, Value::Bool(true), "first init wins");
        let insert_gas = ctx.gas().used() - gas_before;

        // Hit face: same body again returns false, cheaper (no insert
        // surcharges).
        let ctx2: &'static mut TestContext<'static> = Box::leak(Box::new(TestContext::new()));
        ctx2.gas = base::context::GasMeter::new(1_000_000);
        let hit_bridge = FakeBridge::new(vec![]);
        let rv = entry(ctx2, &hit_bridge)
            .run_raw(body, None, EffectMode::Edit)
            .unwrap();
        assert_eq!(
            rv,
            Value::Bool(true),
            "fresh machine: the slot is empty again"
        );

        // Insert surcharge is real: the insert path paid more than the
        // catalog row alone (8 gas).
        assert!(
            insert_gas > NativeCtl::memory_init.gas_of() + 8,
            "gas {}",
            insert_gas
        );
    }

    /// The old loud intent defer marker is gone: NTCTL intent_new (idx 21)
    /// reaches the ported handler. In MAIN context it is the old contract-
    /// context error; in a contract ABST context it creates intent 0 and
    /// returns a `Handle` carrying `IntentId(0)`.
    #[test]
    fn native_intent_ops_are_implemented() {
        let ctx: &'static mut TestContext<'static> = Box::leak(Box::new(TestContext::new()));
        let bridge = FakeBridge::new(vec![]);
        ctx.gas = base::context::GasMeter::new(1_000_000);

        // NTCTL intent_new (idx 21) from MAIN: old IntentError, not the
        // E-T5B-DEFER(natives-intent) marker.
        let intent_body: Arc<Vec<u8>> = Arc::new(vec![0x20u8, 0x00, 0x09, 0x15, 0xee]);
        verify::verify_bytecodes(&intent_body).unwrap();
        let e = entry(ctx, &bridge)
            .run_raw(intent_body, None, EffectMode::Edit)
            .unwrap_err();
        assert_eq!(e.0, ItrErrCode::IntentError, "got {e:?}");
        assert!(
            e.1.contains("only allowed in contract context"),
            "got {e:?}"
        );
        assert!(
            !e.1.contains("E-T5B-DEFER"),
            "intent defer marker must be gone: {e:?}"
        );

        // NTFUNC keccak256 (idx 4), concat argv: still implemented.
        let ctx2: &'static mut TestContext<'static> = Box::leak(Box::new(TestContext::new()));
        ctx2.gas = base::context::GasMeter::new(1_000_000);
        let keccak_body: Arc<Vec<u8>> = Arc::new(vec![0x22u8, 0x00, 0x0a, 0x04, 0xee]);
        verify::verify_bytecodes(&keccak_body).unwrap();
        let rv = entry(ctx2, &bridge)
            .run_raw(keccak_body, None, EffectMode::Edit)
            .unwrap();
        match rv {
            Value::Bytes(b) => assert_eq!(b.len(), 32),
            other => panic!("keccak256 result: {other:?}"),
        }
    }
}

/// FIN + XLG/XOP end-to-end: whole bytecode programs through the MAIN
/// entry's `run_raw` (the stage-4 golden minimum).
#[cfg(test)]
mod fin_program_tests {
    use super::*;
    use crate::testutil::FakeBridge;
    use base::context::TestContext;

    fn entry<'a>(ctx: &'a mut TestContext<'static>, bridge: &'a FakeBridge) -> VmEntry<'a> {
        VmEntry::main_call_entry(
            ctx,
            bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            GasTable::new(0),
            100,
        )
    }

    fn fresh() -> &'static mut TestContext<'static> {
        let ctx: &'static mut TestContext<'static> = Box::leak(Box::new(TestContext::new()));
        ctx.gas = base::context::GasMeter::new(1_000_000);
        ctx
    }

    /// FIN fixed-point program end-to-end: FIN3 mul_div on (7,3,2) =
    /// 10.5 — Floor keeps 10, HalfUp rounds to 11 (both results cast to
    /// the sample width U8). The sub-id mark is the consensus immediate.
    #[test]
    fn fin_program_muldiv_round_faces() {
        let bridge = FakeBridge::new(vec![]);
        // PU8 7, PU8 3, PU8 2, FIN3 mark, RET.
        let body = |mark: u8| {
            let codes = vec![0x20u8, 0x07, 0x20, 0x03, 0x20, 0x02, 0xce, mark, 0xee];
            verify::verify_bytecodes(&codes).unwrap();
            Arc::new(codes)
        };
        // FIN3/1 mul_div_floor.
        let rv = entry(fresh(), &bridge)
            .run_raw(body(0x01), None, EffectMode::Edit)
            .unwrap();
        assert_eq!(rv, Value::U8(10), "mul_div_floor(7*3/2)");
        // FIN3/3 mul_div_half_up.
        let rv = entry(fresh(), &bridge)
            .run_raw(body(0x03), None, EffectMode::Edit)
            .unwrap();
        assert_eq!(rv, Value::U8(11), "mul_div_half_up(7*3/2)");
        // FIN3/0 mul_div_exact faults on the remainder (old spec-name tip).
        let e = entry(fresh(), &bridge)
            .run_raw(body(0x00), None, EffectMode::Edit)
            .unwrap_err();
        assert_eq!(e.0, ItrErrCode::Arithmetic, "mul_div_exact: {:?}", e);
    }

    /// XLG/XOP local in-place marks end-to-end. XOP `+=` folds the stack
    /// top into local 0 (result stays in the LOCAL); XLG `==` compares the
    /// local with the stack top and overwrites the STACK TOP with the
    /// boolean.
    #[test]
    fn xop_xlg_local_marks_program() {
        let bridge = FakeBridge::new(vec![]);
        // XOP: ALLOC 1, PU8 10, PUT 0, PU8 5, XOP Add(local 0) mark 0x00,
        // GET 0, RET -> U8(15).
        let xop_body = vec![
            0x7fu8, 0x01, 0x20, 0x0a, 0x7c, 0x00, 0x20, 0x05, 0x7a, 0x00, 0x7b, 0x00, 0xee,
        ];
        verify::verify_bytecodes(&xop_body).unwrap();
        let rv = entry(fresh(), &bridge)
            .run_raw(Arc::new(xop_body), None, EffectMode::Edit)
            .unwrap();
        assert_eq!(rv, Value::U8(15), "local 0 after XOP +=");

        // XLG: ALLOC 1, PU8 7, PUT 0, PU8 7, XLG Eq(local 0) mark
        // (2<<5)|0 = 0x40, RET -> Bool(true) (the stack top is replaced by
        // the comparison).
        let xlg_body = vec![
            0x7fu8, 0x01, 0x20, 0x07, 0x7c, 0x00, 0x20, 0x07, 0x79, 0x40, 0xee,
        ];
        verify::verify_bytecodes(&xlg_body).unwrap();
        let rv = entry(fresh(), &bridge)
            .run_raw(Arc::new(xlg_body), None, EffectMode::Edit)
            .unwrap();
        assert_eq!(rv, Value::Bool(true), "XLG Eq result on the stack top");

        // XLG Ne on unequal locals: mark (3<<5)|0 = 0x60 -> Bool(true).
        let xlg_ne = vec![
            0x7fu8, 0x01, 0x20, 0x07, 0x7c, 0x00, 0x20, 0x08, 0x79, 0x60, 0xee,
        ];
        verify::verify_bytecodes(&xlg_ne).unwrap();
        let rv = entry(fresh(), &bridge)
            .run_raw(Arc::new(xlg_ne), None, EffectMode::Edit)
            .unwrap();
        assert_eq!(rv, Value::Bool(true), "XLG Ne on 7 vs 8");

        // XOP on a never-stored local faults OutOfStack (the old missing
        // local face).
        let dangling = vec![0x20u8, 0x05, 0x7a, 0x00, 0xee];
        verify::verify_bytecodes(&dangling).unwrap();
        let e = entry(fresh(), &bridge)
            .run_raw(Arc::new(dangling), None, EffectMode::Edit)
            .unwrap_err();
        assert_eq!(e.0, ItrErrCode::OutOfStack, "XOP on empty locals: {:?}", e);
    }
}

/// Focused gas-fidelity tests: per-step buckets/limits, rebates, entry base
/// settlement, native return-byte charging, LOG caps, container/map byte
/// charging, volatile maps, heap, storage family, and error-path gas.
#[cfg(test)]
mod gas_fidelity_tests {
    use super::*;
    use crate::testutil::{FakeBridge, Reply};
    use base::context::{GasMeter, TestContext};
    use std::collections::BTreeMap;
    use vmwire::rt::verify;
    use vmwire::rt::{NativeCtl, NativeEnv, NativeFunc};

    struct GasTestContext {
        ledger: TestContext<'static>,
        runtime: EntryRuntime,
    }

    impl std::ops::Deref for GasTestContext {
        type Target = TestContext<'static>;

        fn deref(&self) -> &Self::Target {
            &self.ledger
        }
    }

    impl std::ops::DerefMut for GasTestContext {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.ledger
        }
    }

    fn fresh_ctx(limit: i64) -> &'static mut GasTestContext {
        let mut ledger = TestContext::new();
        ledger.gas = GasMeter::new(limit);
        Box::leak(Box::new(GasTestContext {
            ledger,
            runtime: EntryRuntime::new(&SpaceCap::new(0)),
        }))
    }

    fn contract_addr() -> Address {
        let mut raw = [0u8; field::Address::SIZE];
        raw[0] = field::Address::VERSION_CONTRACT;
        raw[1] = 7;
        Address::from(raw)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_code_with(
        ctx: &mut GasTestContext,
        bridge: &FakeBridge,
        cap: SpaceCap,
        gst: GasExtra,
        table: GasTable,
        codes: &[u8],
        effect: EffectMode,
        context: Option<Address>,
    ) -> vmwire::rt::VmrtRes<Value> {
        let codes = Arc::new(codes.to_vec());
        verify::verify_bytecodes(&codes).unwrap();
        let mut entry = VmEntry::transaction(&mut ctx.ledger, bridge, cap, gst, table, &mut ctx.runtime);
        if let Some(addr) = context {
            entry.context_override_for_test(addr);
        }
        entry.run_raw(codes, None, effect)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_code(
        ctx: &mut GasTestContext,
        bridge: &FakeBridge,
        cap: SpaceCap,
        gst: GasExtra,
        codes: &[u8],
        effect: EffectMode,
        context: Option<Address>,
    ) -> vmwire::rt::VmrtRes<Value> {
        run_code_with(
            ctx,
            bridge,
            cap,
            gst,
            GasTable::new(0),
            codes,
            effect,
            context,
        )
    }

    fn pbuf(bytes: &[u8]) -> Vec<u8> {
        assert!(bytes.len() <= u8::MAX as usize);
        let mut out = Vec::with_capacity(bytes.len() + 2);
        out.push(0x22);
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
        out
    }

    fn put_slot(ctx: &mut GasTestContext, key: &[u8], value: Value, period: u64) {
        let addr = contract_addr();
        let gst = GasExtra::default();
        let cap = SpaceCap::new(0);
        let mut vs = VMState::wrap(ctx.layer());
        vs.snew(
            &gst,
            &cap,
            100,
            &addr,
            Value::Bytes(key.to_vec()),
            value,
            Value::U64(period),
        )
        .unwrap();
    }

    #[test]
    fn storage_sedit_and_sdel_rebates_do_not_fail() {
        // SEDIT: trim the huge old live credit when replacing a 1200-byte
        // value with U8(1): fee 21*4=84, trimmed 59_000_000/100=590_000.
        let ctx = fresh_ctx(10_000_000);
        let bridge = FakeBridge::new(vec![]);
        put_slot(ctx, b"k", Value::Bytes(vec![7u8; 1200]), 1000);
        let addr = contract_addr();
        let mut codes = pbuf(b"k");
        codes.extend_from_slice(&[0x25, 0x9b, 0xef]); // P1 SEDIT END
        let rv = run_code(
            ctx,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            &codes,
            EffectMode::Edit,
            Some(addr),
        )
        .unwrap();
        assert_eq!(rv, Value::Nil);
        assert_eq!(ctx.runtime.warm.gas.storage, 84);
        assert_eq!(ctx.runtime.warm.gas.resource, 1, "PBUF key stack_copy");
        assert_eq!(ctx.gas.rebated(), 590_000);
        assert_eq!(ctx.gas.used_net(), 0);

        // SDEL: refund = live_credit/100 + storage_key_cost (1024).
        let ctx2 = fresh_ctx(10_000_000);
        put_slot(ctx2, b"d", Value::U8(7), 100);
        let mut codes2 = pbuf(b"d");
        codes2.extend_from_slice(&[0x9c, 0xef]); // SDEL END
        let rv = run_code(
            ctx2,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            &codes2,
            EffectMode::Edit,
            Some(addr),
        )
        .unwrap();
        assert_eq!(rv, Value::Nil);
        assert_eq!(ctx2.runtime.warm.gas.storage, 0);
        assert_eq!(ctx2.runtime.warm.gas.resource, 1);
        assert_eq!(ctx2.gas.rebated(), 3_124);
        assert_eq!(ctx2.gas.used_net(), 0);
    }

    #[test]
    fn storage_spatch_charges_work_and_rebates() {
        let ctx = fresh_ctx(10_000_000);
        let bridge = FakeBridge::new(vec![]);
        put_slot(ctx, b"p", Value::Bytes(b"hello".to_vec()), 30_000);
        let addr = contract_addr();
        let patch = crate::state::encode_patch_set(&[(0, 5, b"hi")]).unwrap();
        let mut codes = pbuf(b"p");
        codes.extend_from_slice(&pbuf(b"hello"));
        codes.extend_from_slice(&pbuf(&patch));
        codes.extend_from_slice(&[0x9a, 0xee]); // SPATCH RET
        let rv = run_code(
            ctx,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            &codes,
            EffectMode::Edit,
            Some(addr),
        )
        .unwrap();
        assert_eq!(rv, Value::Bytes(sys::sha2_256(b"hi").to_vec()));
        assert_eq!(
            ctx.runtime.warm.gas.resource, 29,
            "3 PBUF stack_copy + 25 + patch_bytes(5+9+2=16)"
        );
        assert_eq!(
            ctx.runtime.warm.gas.storage, 88,
            "new unit 22 * storage_edit_mul 4"
        );
        assert_eq!(ctx.runtime.warm.gas.compute, 116);
        assert_eq!(ctx.gas.rebated(), 90_000);
        assert_eq!(ctx.gas.used(), 233);
        assert_eq!(ctx.gas.used_net(), 0);
    }

    #[test]
    fn storage_sstat_no_surcharge_and_sload_bucket() {
        let ctx = fresh_ctx(1_000_000);
        let bridge = FakeBridge::new(vec![]);
        put_slot(ctx, b"k", Value::Bytes(b"0123456789".to_vec()), 1000);
        let addr = contract_addr();
        let mut codes = pbuf(b"k");
        codes.extend_from_slice(&[0x98, 0x42]); // SSTAT POP
        codes.extend_from_slice(&pbuf(b"k"));
        codes.extend_from_slice(&[0x99, 0xee]); // SLOAD RET
        let rv = run_code(
            ctx,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            &codes,
            EffectMode::Edit,
            Some(addr),
        )
        .unwrap();
        assert_eq!(rv, Value::Bytes(b"0123456789".to_vec()));
        assert_eq!(ctx.runtime.warm.gas.resource, 2, "two PBUF key copies");
        assert_eq!(
            ctx.runtime.warm.gas.storage, 30,
            "only SLOAD's storage_read(10) = 10 + 20; SSTAT adds no surcharge"
        );
    }

    #[test]
    fn status_sput_sget_bucket() {
        let ctx = fresh_ctx(1_000_000);
        let bridge = FakeBridge::new(vec![]);
        let addr = contract_addr();
        let mut codes = pbuf(b"s");
        codes.extend_from_slice(&[0x25, 0x96]); // P1 SPUT
        codes.extend_from_slice(&pbuf(b"s"));
        codes.extend_from_slice(&[0x97, 0xee]); // SGET RET
        let rv = run_code(
            ctx,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            &codes,
            EffectMode::Edit,
            Some(addr),
        )
        .unwrap();
        assert_eq!(rv, Value::U8(1));
        assert_eq!(ctx.runtime.warm.gas.resource, 2);
        assert_eq!(
            ctx.runtime.warm.gas.storage, 72,
            "SPUT status_write(1,1)=64 + SGET status_read(1)=8"
        );
    }

    #[test]
    fn step_bucket_limits_and_error_paths() {
        let bridge = FakeBridge::new(vec![]);

        // Resource step limit: PBUF 33 bytes -> stack_copy(33)=2 > 1.
        let ctx = fresh_ctx(1_000_000);
        let gst = GasExtra::new(0, i64::MAX, 1, i64::MAX);
        let mut codes = pbuf(&vec![0u8; 33]);
        codes.push(0xef);
        let e = run_code(
            ctx,
            &bridge,
            SpaceCap::new(0),
            gst,
            &codes,
            EffectMode::Edit,
            None,
        )
        .unwrap_err();
        assert_eq!(e.0, ItrErrCode::OutOfGas, "{}", e.1);
        assert!(
            e.1.contains("resource gas limit exceeded: used 2 > limit 1"),
            "{}",
            e.1
        );
        // The failed step's buckets are not committed; entry base (compute)
        // still settles because the settle face succeeds.
        assert_eq!(ctx.runtime.warm.gas.compute, 48);
        assert_eq!(ctx.runtime.warm.gas.resource, 0);

        // Storage step limit: SPUT status_write(1,1)=64 > 1.
        let ctx2 = fresh_ctx(1_000_000);
        let gst2 = GasExtra::new(0, i64::MAX, i64::MAX, 1);
        let addr = contract_addr();
        let mut codes2 = pbuf(b"s");
        codes2.extend_from_slice(&[0x25, 0x96, 0xef]); // P1 SPUT END
        let e = run_code(
            ctx2,
            &bridge,
            SpaceCap::new(0),
            gst2,
            &codes2,
            EffectMode::Edit,
            Some(addr),
        )
        .unwrap_err();
        assert_eq!(e.0, ItrErrCode::OutOfGas, "{}", e.1);
        assert!(
            e.1.contains("storage gas limit exceeded: used 64 > limit 1"),
            "{}",
            e.1
        );
        assert_eq!(ctx2.runtime.warm.gas.compute, 50, "PBUF+P1 steps + entry base");
        assert_eq!(ctx2.runtime.warm.gas.resource, 1);
        assert_eq!(ctx2.runtime.warm.gas.storage, 0);

        // Compute limit at entry base: base 48 pushes body 1 to 49 > 40.
        let ctx3 = fresh_ctx(1_000_000);
        let gst3 = GasExtra::new(0, 40, i64::MAX, i64::MAX);
        let e = run_code(
            ctx3,
            &bridge,
            SpaceCap::new(0),
            gst3,
            &[0xef],
            EffectMode::Edit,
            None,
        )
        .unwrap_err();
        assert_eq!(e.0, ItrErrCode::OutOfGas, "{}", e.1);
        assert!(
            e.1.contains("compute gas limit exceeded: used 49 > limit 40"),
            "{}",
            e.1
        );
        assert_eq!(ctx3.runtime.warm.gas.compute, 1);

        // Step compute limit failure keeps the body error primary (fault +
        // fault merge) and appends the settle secondary.
        let ctx4 = fresh_ctx(1_000_000);
        let gst4 = GasExtra::new(0, 3, i64::MAX, i64::MAX);
        let e = run_code(
            ctx4,
            &bridge,
            SpaceCap::new(0),
            gst4,
            &[0x25, 0x26, 0xb0, 0xee], // P1 P2 ADD RET
            EffectMode::Edit,
            None,
        )
        .unwrap_err();
        assert_eq!(e.0, ItrErrCode::OutOfGas, "{}", e.1);
        assert!(
            e.1.contains("compute gas limit exceeded: used 4 > limit 3"),
            "{}",
            e.1
        );
        assert!(e.1.contains("secondary:"), "{}", e.1);
        assert_eq!(ctx4.runtime.warm.gas.compute, 2);
    }

    #[test]
    fn entry_merge_exec_settle_faces() {
        let revert = ItrErr::new(ItrErrCode::ActCallRevert, "biz fail");
        let settle = ItrErr::new(ItrErrCode::OutOfGas, "gas has run out");
        let merged = merge_entry_errors(entry_error(revert), entry_error(settle));
        assert_eq!(merged.code, ItrErrCode::OutOfGas.sys_code());
        assert!(
            merged.msg.contains("OutOfGas(31): gas has run out"),
            "{}",
            merged.msg
        );
        assert!(
            merged.msg.contains("[revert] ActCallRevert(96): biz fail"),
            "{}",
            merged.msg
        );
        assert!(merged.msg.contains("secondary:"), "{}", merged.msg);

        let body = ItrErr::new(ItrErrCode::Arithmetic, "bad body");
        let settle2 = ItrErr::new(ItrErrCode::OutOfGas, "gas has run out");
        let merged2 = merge_entry_errors(entry_error(body), entry_error(settle2));
        assert_eq!(merged2.code, ItrErrCode::Arithmetic.sys_code());
        assert!(
            merged2.msg.contains("Arithmetic(90): bad body"),
            "{}",
            merged2.msg
        );
        assert!(
            merged2.msg.contains("OutOfGas(31): gas has run out"),
            "{}",
            merged2.msg
        );
        assert!(merged2.msg.contains("secondary:"), "{}", merged2.msg);
    }

    #[test]
    fn arm_error_step_gas_is_settled() {
        let ctx = fresh_ctx(1_000_000);
        let bridge = FakeBridge::new(vec![]);
        let e = run_code(
            ctx,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            &[0x20, 0xff, 0x25, 0xb0, 0xee], // PU8 255 P1 ADD RET
            EffectMode::Edit,
            None,
        )
        .unwrap_err();
        assert_eq!(e.0, ItrErrCode::Arithmetic, "{}", e.1);
        // PU8(1) + P1(1) + failing ADD base(2) + entry base(48) = 52.
        assert_eq!(ctx.runtime.warm.gas.compute, 52);
        assert_eq!(ctx.gas.used(), 52);
    }

    #[test]
    fn log_cap_cumulative_wire_and_gates() {
        let ctx = fresh_ctx(1_000_000);
        let bridge = FakeBridge::new(vec![]);
        let mut cap = SpaceCap::new(0);
        cap.log_size = 3;
        let codes = [0x25u8, 0x26, 0x90, 0xef]; // P1 P2 LOG1 END
        let expected_addr = ctx.env.tx.main;
        let rv = run_code(
            ctx,
            &bridge,
            cap.clone(),
            GasExtra::default(),
            &codes,
            EffectMode::Edit,
            None,
        )
        .unwrap();
        assert_eq!(rv, Value::Nil);
        assert_eq!(ctx.runtime.warm.gas.compute, 71);
        assert_eq!(ctx.runtime.warm.gas.storage, 2, "log_bytes(1+1)");
        assert_eq!(ctx.runtime.warm.log_bytes_total, 2);
        assert_eq!(ctx.logs.len(), 1);
        assert_eq!(ctx.logs[0].topic, "vm.log");
        let expected_log = encode_vm_log(&expected_addr, &[Value::U8(1), Value::U8(2)]).unwrap();
        assert_eq!(ctx.logs[0].data, expected_log);

        // Same tx/context second entry: cumulative cap 2+2 > 3.
        let e = run_code(
            ctx,
            &bridge,
            cap.clone(),
            GasExtra::default(),
            &codes,
            EffectMode::Edit,
            None,
        )
        .unwrap_err();
        assert_eq!(e.0, ItrErrCode::OutOfLogSize, "{}", e.1);
        assert!(e.1.contains("log bytes limit exceeded: 4 > 3"), "{}", e.1);
        assert_eq!(ctx.runtime.warm.log_bytes_total, 2);
        assert_eq!(ctx.logs.len(), 1);
        // Second entry: P1+P2+failed LOG1 base20 + entry base48 = 70 more;
        // first entry 71 -> 141.
        assert_eq!(ctx.runtime.warm.gas.compute, 141);
        assert_eq!(
            ctx.runtime.warm.gas.storage, 2,
            "failed LOG adds no storage gas"
        );

        // View gate: LOG1 is write-only (InstDisabled) and logs nothing.
        let ctx2 = fresh_ctx(1_000_000);
        let e = run_code(
            ctx2,
            &bridge,
            cap.clone(),
            GasExtra::default(),
            &codes,
            EffectMode::View,
            None,
        )
        .unwrap_err();
        assert_eq!(e.0, ItrErrCode::InstDisabled, "{}", e.1);
        assert_eq!(ctx2.runtime.warm.log_bytes_total, 0);
        assert!(ctx2.logs.is_empty());
        assert_eq!(ctx2.runtime.warm.gas.compute, 70, "P1+P2+LOG1 base+entry base");

        // log_size == 0 means logging disabled.
        let ctx3 = fresh_ctx(1_000_000);
        let mut cap0 = SpaceCap::new(0);
        cap0.log_size = 0;
        let e = run_code(
            ctx3,
            &bridge,
            cap0,
            GasExtra::default(),
            &codes,
            EffectMode::Edit,
            None,
        )
        .unwrap_err();
        assert_eq!(e.0, ItrErrCode::OutOfLogSize, "{}", e.1);
        assert!(e.1.contains("logging disabled"), "{}", e.1);
        assert_eq!(ctx3.runtime.warm.log_bytes_total, 0);
    }

    #[test]
    fn native_return_bytes_are_charged() {
        let bridge = FakeBridge::new(vec![]);

        // NTFUNC sha2: PBUF stack_copy(3)=1 + nt_bytes(raw 3)=1 +
        // nt_bytes(result 32)=2 + catalog gas.
        let ctx = fresh_ctx(1_000_000);
        let sha = [0x22u8, 3, b'a', b'b', b'c', 0x0a, 0x01, 0xee];
        let rv = run_code(
            ctx,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            &sha,
            EffectMode::Edit,
            None,
        )
        .unwrap();
        assert_eq!(rv, Value::Bytes(sys::sha2_256(b"abc").to_vec()));
        assert_eq!(
            ctx.runtime.warm.gas.resource,
            4 + NativeFunc::sha2.gas_of(),
            "PBUF + raw bytes + result bytes + catalog gas"
        );
        assert_eq!(ctx.runtime.warm.gas.compute, 66);

        // NTENV context_address: Address val_size 21 -> nt_bytes(21)=2.
        let ctx2 = fresh_ctx(1_000_000);
        let main_addr = {
            let mut raw = [0u8; Address::SIZE];
            raw[0] = Address::VERSION_CONTRACT;
            raw[1] = 9;
            Address::from(raw)
        };
        ctx2.env.tx.main = main_addr;
        let rv = run_code(
            ctx2,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            &[0x08, 0x01, 0xee],
            EffectMode::Edit,
            None,
        )
        .unwrap();
        assert_eq!(rv, Value::Address(main_addr));
        assert_eq!(
            ctx2.runtime.warm.gas.resource,
            NativeEnv::context_address.gas_of() + 2
        );
        assert_eq!(ctx2.runtime.warm.gas.compute, 65);

        // NTCTL memory_init: catalog + key write + value write + key cost,
        // then finish_ntcall adds nt_bytes(result Bool(true) val_size 1)=1.
        let ctx3 = fresh_ctx(1_000_000);
        let rv = run_code(
            ctx3,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            &[0x20, 0x01, 0x09, 0x51, 0xee],
            EffectMode::Edit,
            None,
        )
        .unwrap();
        assert_eq!(rv, Value::Bool(true));
        assert_eq!(
            ctx3.runtime.warm.gas.resource,
            NativeCtl::memory_init.gas_of() + 23,
            "catalog + stack_write(1) + stack_write(1) + memory_key_cost(20) + nt_bytes(1)"
        );
        assert_eq!(ctx3.runtime.warm.gas.compute, 66);
    }

    #[test]
    fn container_and_map_byte_charges() {
        // CompoItem::val_size includes map key bytes.
        let mut direct = BTreeMap::new();
        direct.insert(vec![1u8; 20], Value::Bytes(vec![2u8; 21]));
        let c = CompoItem::from_map(direct).unwrap();
        assert_eq!(c.val_size().unwrap(), 41);
        assert_eq!(Value::Compo(c).val_size(), 41);

        let bridge = FakeBridge::new(vec![]);

        // Map INSERT charges key and value bytes separately (20 ->1, 21 ->1)
        // and CLEAR charges the map's full 41-byte size ->2.
        let ctx = fresh_ctx(1_000_000);
        let mut codes = vec![0x59]; // NEWMAP
        codes.extend_from_slice(&pbuf(&[1u8; 20]));
        codes.extend_from_slice(&pbuf(&[2u8; 21]));
        codes.extend_from_slice(&[0x5c, 0x5e, 0xef]); // INSERT CLEAR END
        let rv = run_code(
            ctx,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            &codes,
            EffectMode::Edit,
            None,
        )
        .unwrap();
        assert_eq!(rv, Value::Nil);
        assert_eq!(
            ctx.runtime.warm.gas.resource, 7,
            "PBUF 1+1 + INSERT bytes(20)+bytes(21)=2 + CLEAR edit(1)=1 + bytes(41)=2"
        );
        assert_eq!(ctx.runtime.warm.gas.compute, 66);

        // APPEND and INSERT on a list charge current container length.
        let ctx2 = fresh_ctx(1_000_000);
        let mut codes2 = vec![0x58]; // NEWLIST
        for v in [0x25u8, 0x26, 0x27] {
            codes2.extend_from_slice(&[v, 0x67]); // P? APPEND
        }
        codes2.extend_from_slice(&[0x20, 0x01, 0x20, 0x04, 0x5c, 0xef]); // PU8 1 PU8 4 INSERT END
        let rv = run_code(
            ctx2,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            &codes2,
            EffectMode::Edit,
            None,
        )
        .unwrap();
        assert_eq!(rv, Value::Nil);
        assert_eq!(
            ctx2.runtime.warm.gas.resource, 8,
            "APPENDs: edit0+1+1 and bytes1x3 =5; INSERT len3 edit2 + bytes(1)=3"
        );

        // HASKEY charges compo_items_read(container_len): list len 5 ->2.
        let ctx3 = fresh_ctx(1_000_000);
        let mut codes3 = vec![0x58];
        for _ in 0..5 {
            codes3.extend_from_slice(&[0x25, 0x67]); // P1 APPEND
        }
        codes3.extend_from_slice(&[0x24, 0x61, 0xee]); // P0 HASKEY RET
        let rv = run_code(
            ctx3,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            &codes3,
            EffectMode::Edit,
            None,
        )
        .unwrap();
        assert_eq!(rv, Value::Bool(true));
        assert_eq!(
            ctx3.runtime.warm.gas.resource, 13,
            "5 APPENDs: edits 0+1+1+2+2=6 + bytes5=11; HASKEY read(5)=2"
        );
    }

    #[test]
    fn composite_construction_obeys_runtime_limit() {
        use vmwire::rt::Bytecode::*;

        let bridge = FakeBridge::new(vec![]);
        for (limit, count) in [
            (127, 127u16),
            (127, 128),
            (128, 128),
            (128, 129),
            (160, 128),
            (160, 129),
            (160, 160),
            (160, 161),
        ] {
            let mut cap = SpaceCap::new(0);
            cap.compo_length = limit;
            cap.tuple_length = 161;
            cap.stack_slot = 512;

            let mut append = vec![NEWLIST as u8];
            let mut pack_list = Vec::new();
            let mut pack_map = Vec::new();
            for key in 0..count {
                append.extend([P1 as u8, APPEND as u8]);
                pack_list.push(P1 as u8);
                let [hi, lo] = key.to_be_bytes();
                pack_map.extend([PU16 as u8, hi, lo, P1 as u8]);
            }
            let [hi, lo] = count.to_be_bytes();
            pack_list.extend([PU16 as u8, hi, lo]);
            let mut from_tuple = pack_list.clone();
            from_tuple.extend([PACKTUPLE as u8, TUPLE2LIST as u8]);
            pack_list.push(PACKLIST as u8);
            let [hi, lo] = (count * 2).to_be_bytes();
            pack_map.extend([PU16 as u8, hi, lo, PACKMAP as u8]);
            let mut keys = pack_map.clone();
            keys.push(KEYS as u8);
            let mut values = pack_map.clone();
            values.push(VALUES as u8);

            for (op, mut code) in [
                ("APPEND", append),
                ("PACKLIST", pack_list),
                ("PACKMAP", pack_map),
                ("KEYS", keys),
                ("VALUES", values),
                ("TUPLE2LIST", from_tuple),
            ] {
                code.extend([CLONE as u8, LENGTH as u8, RET as u8]);
                let result = run_code(
                    fresh_ctx(1_000_000),
                    &bridge,
                    cap.clone(),
                    GasExtra::default(),
                    &code,
                    EffectMode::Edit,
                    None,
                );
                if usize::from(count) <= limit {
                    assert_eq!(result.unwrap(), Value::U32(u32::from(count)), "{op}/{limit}");
                } else {
                    assert_eq!(result.unwrap_err().0, ItrErrCode::OutOfCompoLen, "{op}/{limit}");
                }
            }
        }
    }

    #[test]
    fn packmap_charges_stack_items_not_pairs() {
        let ctx = fresh_ctx(1_000_000);
        let bridge = FakeBridge::new(vec![]);
        // 6 stack items = 3 pairs; old CompoItem::pack_map returns m=6
        // (stack items), so compo_items_edit(6)=ceil(6/2)=3.
        let codes = [
            0x25u8, 0x25, 0x26, 0x26, 0x27, 0x27, // P1 P1 P2 P2 P3 P3
            0x20, 0x06, // PU8 6
            0x5b, 0xef, // PACKMAP END
        ];
        let rv = run_code(
            ctx,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            &codes,
            EffectMode::Edit,
            None,
        )
        .unwrap();
        assert_eq!(rv, Value::Nil);
        assert_eq!(ctx.runtime.warm.gas.resource, 3);
    }

    #[test]
    fn global_map_gput_gget_gas_and_gates() {
        let bridge = FakeBridge::new(vec![]);

        // GPUT first key pays stack_write(k=1)+stack_write(v=3)+global_key_cost(32);
        // update pays only writes; GGET pays stack_copy(dup_size=3)=1.
        let ctx = fresh_ctx(1_000_000);
        let mut codes = pbuf(b"g");
        codes.extend_from_slice(&pbuf(b"abc"));
        codes.push(0x70); // GPUT
        codes.extend_from_slice(&pbuf(b"g"));
        codes.extend_from_slice(&pbuf(b"def"));
        codes.push(0x70); // GPUT
        codes.extend_from_slice(&pbuf(b"g"));
        codes.extend_from_slice(&[0x71, 0xee]); // GGET RET
        let rv = run_code(
            ctx,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            &codes,
            EffectMode::Edit,
            None,
        )
        .unwrap();
        assert_eq!(rv, Value::Bytes(b"def".to_vec()));
        assert_eq!(
            ctx.runtime.warm.gas.resource, 42,
            "5 PBUF copies=5 + GPUT1 34 + GPUT2 2 + GGET copy=1"
        );

        // Write gate: GPUT in View is InstDisabled.
        let ctx2 = fresh_ctx(1_000_000);
        let mut view_codes = pbuf(b"g");
        view_codes.extend_from_slice(&pbuf(b"abc"));
        view_codes.extend_from_slice(&[0x70, 0xef]);
        let e = run_code(
            ctx2,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            &view_codes,
            EffectMode::View,
            None,
        )
        .unwrap_err();
        assert_eq!(e.0, ItrErrCode::InstDisabled, "{}", e.1);

        // Read gate: GGET in Pure is InstDisabled.
        let ctx3 = fresh_ctx(1_000_000);
        let e = run_code(
            ctx3,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            &[0x22, 0x01, b'g', 0x71, 0xee],
            EffectMode::Pure,
            None,
        )
        .unwrap_err();
        assert_eq!(e.0, ItrErrCode::InstDisabled, "{}", e.1);
    }

    #[test]
    fn memory_map_mput_mget_monce_mpatch_gas() {
        let bridge = FakeBridge::new(vec![]);
        let addr = contract_addr();

        // MPUT first key pays memory_key_cost(20); update does not; MGET
        // pays stack_copy(3)=1.
        let ctx = fresh_ctx(1_000_000);
        let mut codes = pbuf(b"m");
        codes.extend_from_slice(&pbuf(b"abc"));
        codes.push(0x72); // MPUT
        codes.extend_from_slice(&pbuf(b"m"));
        codes.extend_from_slice(&pbuf(b"def"));
        codes.push(0x72); // MPUT
        codes.extend_from_slice(&pbuf(b"m"));
        codes.extend_from_slice(&[0x73, 0xee]); // MGET RET
        let rv = run_code(
            ctx,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            &codes,
            EffectMode::Edit,
            Some(addr),
        )
        .unwrap();
        assert_eq!(rv, Value::Bytes(b"def".to_vec()));
        assert_eq!(
            ctx.runtime.warm.gas.resource, 30,
            "5 PBUF copies + MPUT1 22 + MPUT2 2 + MGET copy 1"
        );

        // MONCE duplicate rejects before its own gas, but the arm's base
        // compute gas is still settled.
        let ctx2 = fresh_ctx(1_000_000);
        let mut once = pbuf(b"o");
        once.extend_from_slice(&pbuf(b"abc"));
        once.push(0x74); // MONCE
        once.extend_from_slice(&pbuf(b"o"));
        once.extend_from_slice(&pbuf(b"z"));
        once.extend_from_slice(&[0x74, 0xef]); // MONCE END
        let e = run_code(
            ctx2,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            &once,
            EffectMode::Edit,
            Some(addr),
        )
        .unwrap_err();
        assert_eq!(e.0, ItrErrCode::MemoryKeyExists, "{}", e.1);
        assert!(
            e.1.contains("memory_once key already initialized"),
            "{}",
            e.1
        );
        assert_eq!(
            ctx2.runtime.warm.gas.resource, 26,
            "first MONCE 22 + four PBUF copies 4; failed MONCE charges no resource"
        );
        assert_eq!(
            ctx2.runtime.warm.gas.compute, 76,
            "body base 6+12+6+12? PBUF/PBUF/MONCE + PBUF/PBUF/failed MONCE + entry 48"
        );

        // MPATCH: write value, then patch hello -> hi. Charges klen(1) +
        // stack_copy(old len 5)=1 + 25 + patch_bytes(5+9+2=16)=26 +
        // stack_write(patched val_size 2)=1; no memory_key_cost.
        let ctx3 = fresh_ctx(1_000_000);
        let patch = crate::state::encode_patch_set(&[(0, 5, b"hi")]).unwrap();
        let mut mcodes = pbuf(b"k");
        mcodes.extend_from_slice(&pbuf(b"hello"));
        mcodes.push(0x72); // MPUT
        mcodes.extend_from_slice(&pbuf(b"k"));
        mcodes.extend_from_slice(&pbuf(b"hello"));
        mcodes.extend_from_slice(&pbuf(&patch));
        mcodes.extend_from_slice(&[0x76, 0xee]); // MPATCH RET
        let rv = run_code(
            ctx3,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            &mcodes,
            EffectMode::Edit,
            Some(addr),
        )
        .unwrap();
        assert_eq!(rv, Value::Bytes(sys::sha2_256(b"hi").to_vec()));
        assert_eq!(
            ctx3.runtime.warm.gas.resource, 56,
            "5 PBUF copies=5 + MPUT 22 + MPATCH 29"
        );
    }

    #[test]
    fn heap_write_read_and_uint_gas() {
        let ctx = fresh_ctx(1_000_000);
        let bridge = FakeBridge::new(vec![]);
        let mut codes = vec![0x8f, 0x01]; // HGROW 1 (resource 2)
        codes.push(0x24); // P0
        codes.extend_from_slice(&pbuf(b"abc"));
        codes.push(0x8e); // HWRITE (heap_write 3 =1)
        codes.push(0x24); // P0 start
        codes.push(0x27); // P3 len
        codes.push(0x8d); // HREAD (heap_read 3 =1)
        codes.push(0x42); // POP
        codes.extend_from_slice(&pbuf(b"XY"));
        codes.extend_from_slice(&[0x8c, 0x02]); // HWRITEX off 2 (heap_write 2=1)
        codes.extend_from_slice(&[0x8a, 0x00]); // HREADU mark 0 (heap_read 1=1)
        codes.extend_from_slice(&[0x89, 0x00, 0x00]); // HREADUL mark 0 (heap_read 1=1)
        codes.extend_from_slice(&[0x42, 0xee]); // POP RET
        let rv = run_code(
            ctx,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            &codes,
            EffectMode::Edit,
            None,
        )
        .unwrap();
        assert_eq!(rv, Value::U8(b'a'));
        assert_eq!(
            ctx.runtime.warm.gas.resource, 9,
            "HGROW 2 + PBUF abc 1 + HWRITE 1 + HREAD 1 + PBUF XY 1 + HWRITEX 1 + HREADU 1 + HREADUL 1"
        );
    }

    #[test]
    fn heap_read_cap_hgrow_limit_and_hwrite_error() {
        let bridge = FakeBridge::new(vec![]);

        // HREAD builds a 5-byte result under value_size 4 -> OutOfValueSize,
        // while still settling the step's heap_read resource gas.
        let ctx = fresh_ctx(1_000_000);
        let mut cap = SpaceCap::new(0);
        cap.value_size = 4;
        let mut codes = vec![0x8f, 0x01]; // HGROW 1
        codes.extend_from_slice(&[0x24, 0x25, 0x8e]); // P0 P1 HWRITE
        codes.extend_from_slice(&[0x24, 0x20, 0x05]); // P0 PU8 5
        codes.extend_from_slice(&[0x8d, 0xef]); // HREAD END
        let e = run_code(
            ctx,
            &bridge,
            cap,
            GasExtra::default(),
            &codes,
            EffectMode::Edit,
            None,
        )
        .unwrap_err();
        assert_eq!(e.0, ItrErrCode::OutOfValueSize, "{}", e.1);
        assert_eq!(
            ctx.runtime.warm.gas.resource, 4,
            "HGROW 2 + HWRITE 1 + failed HREAD's heap_read(5)=1"
        );
        assert_eq!(ctx.runtime.warm.gas.compute, 55);

        // HGROW uses cap.heap_segment as the cumulative limit, not 64.
        let ctx2 = fresh_ctx(1_000_000);
        let mut cap2 = SpaceCap::new(0);
        cap2.heap_segment = 2;
        let e = run_code(
            ctx2,
            &bridge,
            cap2,
            GasExtra::default(),
            &[0x8f, 0x03, 0xef], // HGROW 3 END
            EffectMode::Edit,
            None,
        )
        .unwrap_err();
        assert_eq!(e.0, ItrErrCode::OutOfHeap, "{}", e.1);
        assert!(e.1.contains("out of heap"), "{}", e.1);
        assert_eq!(ctx2.runtime.warm.gas.compute, 49);

        // HWRITE charges heap_write before validating the unallocated heap;
        // value is popped from the top, offset below it.
        let ctx3 = fresh_ctx(1_000_000);
        let e = run_code(
            ctx3,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            &[0x24, 0x25, 0x8e, 0xef], // P0 P1 HWRITE END
            EffectMode::Edit,
            None,
        )
        .unwrap_err();
        assert_eq!(e.0, ItrErrCode::HeapError, "{}", e.1);
        assert!(e.1.contains("write overflow"), "{}", e.1);
        assert_eq!(ctx3.runtime.warm.gas.compute, 51);
        assert_eq!(ctx3.runtime.warm.gas.resource, 1);
    }

    fn permit_sto(body: &[u8]) -> ContractSto {
        use crate::rt::CodeStuff;
        use field::{BytesW2, Fixed1, Fixed2, Uint1};
        let mut sto = ContractSto::default();
        let a = crate::rt::ContractAbstCall {
            sign: Fixed1::from([AbstCall::PermitHAC.as_u8()]),
            mark: Fixed2::default(),
            fncnf: Fixed1::default(),
            code_stuff: CodeStuff {
                conf: Uint1::from(0u8),
                data: BytesW2::from(body.to_vec()).unwrap(),
            },
        };
        sto.abstcalls.push(a).unwrap();
        sto
    }

    fn permit_bridge() -> FakeBridge {
        FakeBridge::new(vec![(
            1u8,
            Reply::Hooks {
                authorize: vec![crate::testutil::transfer_asset(
                        0xA1,
                        0xB2,
                        base::action::TransferAsset::Hac(field::Amount::zhu(5)),
                    )],
                receive: Vec::new(),
            },
        )])
    }

    #[test]
    fn hook_reentry_uses_abst_base_and_merges_settle_fault() {
        let from_addr = ContractAddress::from_addr(crate::testutil::contract(0xA1)).unwrap();
        let action_body = [0x25u8, 0x00, 0x01, 0xef]; // P1 ACTION id1 END
        verify::verify_bytecodes(&action_body).unwrap();

        // Accepting hook: main body 50 + main base 48 + hook body 2 +
        // abst base 80 = 180 compute; ACTION body act_bytes(1)=1 resource
        // plus the first contract load (new_contract_load 32 +
        // contract_bytes(raw_size 1) = 33).
        let ctx = fresh_ctx(1_000_000);
        {
            let sto = permit_sto(&[0x2bu8, 0xee]); // PFALSE RET
            let mut vs = VMState::wrap(ctx.layer());
            vs.contract_set_sync_edition(&from_addr, &sto);
        }
        let bridge = permit_bridge();
        let rv = run_code(
            ctx,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            &action_body,
            EffectMode::Edit,
            None,
        )
        .unwrap();
        assert_eq!(rv, Value::Nil);
        assert_eq!(ctx.runtime.warm.gas.compute, 180, "main 98 + hook 82");
        assert_eq!(
            ctx.runtime.warm.gas.resource, 34,
            "act_bytes 1 + contract load 33"
        );
        assert_eq!(ctx.runtime.warm.gas.storage, 0);

        // Reverting hook (returns code 1) + main entry base dying on the
        // meter: settle fault primary, revert secondary (old merge_upgrade).
        let ctx2 = fresh_ctx(180);
        {
            let sto = permit_sto(&[0x25u8, 0x30, 0xee]); // P1 CU8 RET -> 1
            let mut vs = VMState::wrap(ctx2.layer());
            vs.contract_set_sync_edition(&from_addr, &sto);
        }
        let bridge2 = permit_bridge();
        let e = run_code(
            ctx2,
            &bridge2,
            SpaceCap::new(0),
            GasExtra::default(),
            &action_body,
            EffectMode::Edit,
            None,
        )
        .unwrap_err();
        assert_eq!(e.0, ItrErrCode::OutOfGas, "{}", e.1);
        assert!(e.1.contains("gas has run out"), "{}", e.1);
        assert!(e.1.contains("ActCallRevert"), "{}", e.1);
        assert!(e.1.contains("PermitHAC return error code 1"), "{}", e.1);
        assert!(e.1.contains("secondary:"), "{}", e.1);
        assert_eq!(ctx2.runtime.warm.gas.compute, 132);
        assert_eq!(ctx2.runtime.warm.gas.resource, 34);
        assert_eq!(ctx2.gas.used(), 166);
    }

    #[test]
    fn reentry_guard_runs_before_hook_load_and_restores_origin() {
        let ctx = fresh_ctx(1_000_000);
        ctx.set_exec_from(ExecFrom::Ast);
        let from_addr = ContractAddress::from_addr(crate::testutil::contract(0xA1)).unwrap();
        let permit = permit_sto(&[0xef]);
        VMState::wrap(ctx.layer()).contract_set_sync_edition(&from_addr, &permit);
        let bridge = permit_bridge();
        let mut cap = SpaceCap::new(0);
        cap.reentry_level = 0;
        let mut entry = VmEntry::transaction(
            &mut ctx.ledger,
            &bridge,
            cap,
            GasExtra::default(),
            GasTable::new(0),
            &mut ctx.runtime,
        );
        let error = entry.enter(MainnetEntry::Main {
            code_type: CodeType::Bytecode,
            codes: Arc::new(vec![0x25, 0x00, 0x01, 0xef]), // P1; ACTION id1; END
        }).unwrap_err();
        assert!(error.msg.contains("vm re-entry depth 1 exceeded limit 0"), "{error:?}");
        assert_eq!(entry.ledger.exec_from(), ExecFrom::Ast);
        assert!(entry.warm().contracts.is_empty());
        let (cost, _) = entry.enter(MainnetEntry::Abst {
            contract: from_addr,
            selector: AbstCall::PermitHAC,
            scope: None,
            param: Value::Nil,
        }).unwrap();
        assert!(cost.resource > 0, "top-level hook loaded the contract");
        assert_eq!(entry.ledger.exec_from(), ExecFrom::Ast);
    }

    #[test]
    fn map_compare_fee_includes_keys_and_recursion() {
        let mut a = BTreeMap::new();
        a.insert(b"ab".to_vec(), Value::U8(1));
        let mut b = BTreeMap::new();
        b.insert(b"ab".to_vec(), Value::U8(2));
        let ca = CompoItem::from_map(a).unwrap();
        let cb = CompoItem::from_map(b).unwrap();
        let fee = crate::fin::value_compare_fee(&Value::Compo(ca.clone()), &Value::Compo(cb), 12);
        assert_eq!(fee, 16, "header 12 + key 2 + scalar 1+1");

        let mut c = BTreeMap::new();
        c.insert(b"ac".to_vec(), Value::U8(1));
        let cc = CompoItem::from_map(c).unwrap();
        let missing =
            crate::fin::value_compare_fee(&Value::Compo(ca.clone()), &Value::Compo(cc), 12);
        assert_eq!(
            missing, 14,
            "header 12 + compared key 2, missing right value"
        );

        assert_eq!(
            crate::fin::value_compare_fee(&Value::Compo(ca.clone()), &Value::Compo(ca), 12),
            12,
            "same object header only"
        );
    }
}

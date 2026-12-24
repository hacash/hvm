//! Host bridge and transfer fixtures for VM unit tests.

use std::collections::HashMap;
use std::sync::Mutex;

use base::action::{ExecFrom, ResolvedTransfer, TransferAsset};
use base::ledger::Ledger;
use sys::{codes, errc, Ret};

use crate::hostbridge::{ExtCallOut, ExtPolicy, ExtSpec, HostBridge, HostFrame};
use vmwire::rt::{Value, ValueTy};

/// What the fake bridge answers for a host id.
#[derive(Clone, Debug)]
pub enum Reply {
    /// Return this value, no hooks.
    Value(Value),
    /// Return a zero value plus these resolved hook calls (drives the
    /// in-machine reentry path, D25: inline `HookCall`s, no code lookup).
    Hooks { authorize: Vec<ResolvedTransfer>, receive: Vec<ResolvedTransfer> },
}

/// One recorded bridge call.
#[derive(Clone, Debug, PartialEq)]
pub struct CallRecord {
    /// Host id invoked.
    pub id: u8,
    /// Parameter vector exactly as the interpreter passed it.
    pub params: Vec<u8>,
    /// True when `ctx.exec_from()` was Call during the call (the fixed
    /// entry semantics).
    pub exec_from_was_call: bool,
    /// True because the host path is `&mut dyn Ledger`, which has no
    /// `vm_entry`. The machine is suspended for the call; re-entry is not
    /// a method on the type the bridge receives.
    pub vm_slot_was_empty: bool,
}

/// Scriptable fake bridge (D9). Every call is recorded with the context
/// assertions every hvm entry must satisfy.
pub struct FakeBridge {
    state: Mutex<Vec<CallRecord>>,
    replies: HashMap<u8, Reply>,
}

impl FakeBridge {
    /// New fake bridge with the given id -> reply script. Ids without a
    /// script entry fail the call (strict: tests configure what they use).
    pub fn new(replies: Vec<(u8, Reply)>) -> Self {
        FakeBridge { state: Mutex::new(Vec::new()), replies: replies.into_iter().collect() }
    }

    /// Snapshot of the call log so far.
    pub fn calls(&self) -> Vec<CallRecord> {
        self.state.lock().unwrap().clone()
    }
}

impl HostBridge for FakeBridge {
    fn ext_spec(&self, kind: u16) -> Ret<Option<ExtSpec>> {
        Ok(self
            .replies
            .contains_key(&(kind as u8))
            .then_some(ExtSpec { policy: ExtPolicy::Any, ret: ValueTy::U64 }))
    }
    fn ext_call(
        &self,
        ctx: &mut dyn Ledger,
        _: &HostFrame,
        kind: u16,
        body: Vec<u8>,
    ) -> Ret<ExtCallOut> {
        let id = kind as u8;
        self.state.lock().unwrap().push(CallRecord {
            id,
            params: body,
            exec_from_was_call: ctx.exec_from() == ExecFrom::Call,
            vm_slot_was_empty: true,
        });
        let (ret, hooks) = match self.replies.get(&id) {
            Some(Reply::Value(Value::U64(v))) => {
                (v.to_be_bytes().to_vec(), base::action::HookList::empty())
            }
            Some(Reply::Hooks { authorize, receive }) => (
                vec![0; 8],
                base::action::HookList { authorize: authorize.clone(), receive: receive.clone() },
            ),
            _ => return Err(errc(codes::MISSING_REGISTRY_ENTRY, "no test reply")),
        };
        Ok(ExtCallOut { gas: 0, ret, hooks })
    }
}

/// Contract address helper (contract version byte + body filled with `n`).
/// A deterministic fixed address on the 21-byte `field::Address`; no
/// skeleton constructor is involved.
pub fn contract(n: u8) -> field::Address {
    let mut bytes = [0u8; field::Address::SIZE];
    bytes[0] = field::Address::VERSION_CONTRACT;
    for byte in bytes[1..].iter_mut() {
        *byte = n;
    }
    field::Address::from(bytes)
}

/// Transfer item helper with an explicit asset (any `TransferAsset`
/// variant).
pub fn transfer_asset(from: u8, to: u8, asset: TransferAsset) -> ResolvedTransfer {
    ResolvedTransfer { from: contract(from), to: contract(to), asset, action_kind: 0 }
}

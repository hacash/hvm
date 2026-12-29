//! Verify a registered witness when a transfer spends from a script address.

use crate::contract::FnObj;
use crate::gas::GasBuckets;
use crate::hosts::verify_action;
use crate::machine::{entry_error, EntryRequest, VmEntry};
use crate::rt::{IntentScope, ItrErr, ItrErrCode, Value};
use base::action::ResolvedTransfer;
use field::Address;
use hvm_address::VmPolicyExt as _;

use sys::{Error, Ret};

impl VmEntry<'_> {
    /// Recheck the transaction's P2shUnlock and run its lockbox with five arguments.
    /// The proof stores codeconf and witness separately. The stuff field contains
    /// the script address followed by the encoded library list and lockbox bytes.
    pub(super) fn run_p2sh_authorize(
        &mut self,
        transfer: &ResolvedTransfer,
        scope: IntentScope,
    ) -> Ret<GasBuckets> {
        let owner = transfer.from;
        let cap = &self.cap;
        let unlock = self
            .runtime
            .witnesses
            .get(&owner)
            .cloned()
            .ok_or_else(|| Error::fault(format!("p2sh '{}' not found", owner.to_readable())))?;
        let codeconf = crate::rt::CodeConf::parse(unlock.codeconf).map_err(entry_error)?;
        let witness = unlock.witness.as_slice();
        let stuff = unlock.stuff.as_slice();
        // Context addr (scriptmh) + lib table +
        // lockbox bytes.
        if stuff.len() < Address::SIZE + 1 {
            return Err(Error::fault("p2sh code stuff too short"));
        }
        let mut raw = [0u8; Address::SIZE];
        raw.copy_from_slice(&stuff[..Address::SIZE]);
        let context_addr = Address::from(raw);
        if !self.ledger.env().address_policy.is_scriptmh(&context_addr) {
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
        // The script expects five arguments in a fixed order.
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
        // Revalidate the stored proof on every authorization.
        if libs.len() > cap.library {
            return Err(Error::fault(format!(
                "p2sh libs overflow (>={})",
                cap.library
            )));
        }
        for a in &libs {
            if !self.ledger.env().address_policy.is_contract(a) {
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
            return Err(Error::fault(format!(
                "p2sh lockbox bytes too long (>={})",
                cap.p2sh_lockbox_size_max
            )));
        }
        let lockbox_stuff = crate::rt::CodeStuff {
            conf: field::Uint1::from(codeconf.raw()),
            data: field::BytesW2::from(lockbox.to_vec())
                .map_err(|e| ItrErr::new(ItrErrCode::CodeTypeError, &e.msg))?,
        };
        let code = FnObj::prepare(0, lockbox_stuff.try_into()?, None, cap, &mut |op, id| {
            verify_action(self.bridge, op, id)
        })
        .map_err(entry_error)?;
        if witness.len() > cap.value_size {
            return Err(Error::fault("p2sh witness bytes too long"));
        }
        let (cost, _) = self.enter(EntryRequest::P2sh {
            owner,
            context: context_addr,
            libraries: libs.into(),
            code,
            scope,
            param,
        })?;
        Ok(cost)
    }
}

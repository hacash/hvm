//! Run transfer authorization and receipt hooks inside the active transaction.

use hvm_address::VmPolicyExt as _;
mod p2sh;

use super::entry_error;
use super::{EntryRequest, VmEntry};
use crate::gas::GasBuckets;
use crate::machine::HookSide;
use crate::rt::{AbstCall, ContractAddress, IntentScope, Value};
use base::action::ResolvedTransfer;
use field::Address;

use sys::Ret;

impl VmEntry<'_> {
    /// Authorize with the sender's Permit hook or script, or notify the receiver
    /// with Payable. Both use the same transaction meter and contract cache.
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
        if authorize && self.ledger.env().address_policy.is_scriptmh(&owner) {
            return self.run_p2sh_authorize(transfer, scope);
        }
        let contract = ContractAddress::from_addr(owner, &self.ledger.env().address_policy)?;
        let (selector, param) =
            Self::transfer_call(authorize, counterparty, &transfer.asset).map_err(entry_error)?;
        let (cost, _) = self.enter(EntryRequest::Abst {
            contract,
            selector,
            scope,
            param,
        })?;
        Ok(cost)
    }

    /// Choose the Permit or Payable selector and encode arguments for this asset.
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
}

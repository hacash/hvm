//! Contract address derivation and its binary and JSON representations.

use field::{Address, Decode, Encode};
use hvm_address::VmPolicyExt as _;
use ripemd::Ripemd160;
use sys::{codes, errc, Ret};

use ripemd::Digest;

/// Contract address: the CONTRACT-version address wrapping a ripemd160
/// digest. `calculate` is the deploy address derivation
/// (old `ContractAddress::calculate`).
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ContractAddress {
    addr: Address,
}

impl ContractAddress {
    pub const WIDTH: usize = Address::SIZE;

    pub fn calculate(
        addr: &Address,
        nonce: &field::Uint4,
        policy: &chain_policy::ChainPolicy,
    ) -> Ret<Self> {
        addr.validate(policy.context())?;
        let mut data = Vec::with_capacity(Encode::size(addr) + Encode::size(nonce));
        addr.encode_to(&mut data);
        nonce.encode_to(&mut data);
        let hash = sys::calculate_hash(data);
        let digest = Ripemd160::digest(hash);
        Self::from_addr(policy.derive_contract(digest.into())?, policy)
    }

    pub fn from_addr(addr: Address, policy: &chain_policy::ChainPolicy) -> Ret<Self> {
        if !policy.is_contract(&addr) {
            return Err(errc(
                codes::INVALID_FORMAT,
                format!("address version {} is not CONTRACT", addr.version()),
            ));
        }
        Ok(Self { addr })
    }

    pub fn to_addr(&self) -> Address {
        self.addr
    }

    /// Version validation (old `ContractAddress::check`).
    pub fn check(&self, policy: &chain_policy::ChainPolicy) -> Ret<()> {
        if !policy.is_contract(&self.addr) {
            return Err(errc(
                codes::INVALID_FORMAT,
                format!("address version {} is not CONTRACT", self.addr.version()),
            ));
        }
        Ok(())
    }

    pub fn to_readable(&self) -> String {
        self.addr.to_readable()
    }
}

impl Encode for ContractAddress {
    fn size(&self) -> usize {
        Address::SIZE
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        self.addr.encode_to(out);
    }
}

impl Decode<chain_policy::DecodeContext<'_>> for ContractAddress {
    fn validate(&self, ctx: chain_policy::DecodeContext) -> sys::Ret<()> {
        self.check(ctx.address_policy)
    }
    fn decode(buf: &[u8], ctx: chain_policy::DecodeContext) -> Ret<(Self, usize)> {
        let (addr, used) = Address::decode(buf, ctx)?;
        Ok((Self::from_addr(addr, ctx.address_policy)?, used))
    }
}

impl std::ops::Deref for ContractAddress {
    type Target = Address;

    fn deref(&self) -> &Address {
        &self.addr
    }
}

impl field::ToJSON for ContractAddress {
    fn to_json_fmt(&self, fmt: &field::JSONFormater) -> String {
        field::ToJSON::to_json_fmt(&self.addr, fmt)
    }
}

impl field::FromJSON<chain_policy::DecodeContext<'_>> for ContractAddress {
    fn from_json(&mut self, json: &str, ctx: chain_policy::DecodeContext) -> Ret<()> {
        let mut addr = Address::default();
        addr.from_json(json, ctx)?;
        ContractAddress::from_addr(addr, ctx.address_policy).map(|v| {
            self.addr = v.addr;
        })
    }
}

impl field::FieldWireShape for ContractAddress {
    /// Same wire shape as a plain address (`version u8 + hash 20`).
    const WIRE: field::FieldWire = field::FieldWire::Address;
}

impl field::WireElementName for ContractAddress {
    const NAME: &'static str = "ContractAddress";
}

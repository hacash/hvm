//! Minimum VM fee purity by activation height.

use field::{Decode, Encode, Reader, Uint8};
use sys::{codes, errc, Ret};

/// The `vm_fee_purity` param section (old `VmExecutionParams` fee purity
/// floor profile): `[initial u64 BE][u32 BE count][count × (activation u64 BE, next u64 BE)]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmFeePurityParams {
    /// The chain pricing unit (u232 per billing byte) floor at genesis
    /// (mainnet 5×10¹⁰).
    pub initial_floor: u64,
    /// Height-gated floor reductions; a reduction applies from
    /// `activation` and only ever lowers the floor.
    pub reductions: Vec<(u64, u64)>,
}

impl base::params::ParamSection for VmFeePurityParams {
    const SECTION_NAME: &'static str = "vm_fee_purity";
}

impl Encode for VmFeePurityParams {
    fn size(&self) -> usize {
        8 + 4 + self.reductions.len() * 16
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        Uint8::from(self.initial_floor).encode_to(out);
        out.extend_from_slice(&(self.reductions.len() as u32).to_be_bytes());
        for (a, n) in &self.reductions {
            Uint8::from(*a).encode_to(out);
            Uint8::from(*n).encode_to(out);
        }
    }
}

impl<C: Copy> Decode<C> for VmFeePurityParams {
    fn validate(&self, _ctx: C) -> sys::Ret<()> {
        Ok(())
    }
    fn decode(buf: &[u8], _ctx: C) -> Ret<(Self, usize)> {
        let mut r = Reader::new(buf, ());
        let initial: field::Uint8 = r.read()?;
        if r.remaining() < 4 {
            return Err(errc(
                codes::INVALID_FORMAT,
                "fee purity schedule length truncated",
            ));
        }
        let mut len_bytes = [0u8; 4];
        len_bytes.copy_from_slice(&buf[r.used()..r.used() + 4]);
        r.skip(4)?;
        let len = u32::from_be_bytes(len_bytes) as usize;
        let mut reductions = Vec::with_capacity(len);
        for _ in 0..len {
            let a: field::Uint8 = r.read()?;
            let n: field::Uint8 = r.read()?;
            reductions.push((a.uint(), n.uint()));
        }
        Ok((
            VmFeePurityParams {
                initial_floor: initial.uint(),
                reductions,
            },
            r.used(),
        ))
    }
}

impl VmFeePurityParams {
    /// Old `fee_purity_floor_at`: the genesis floor lowered by every
    /// reduction active at `height` (a reduction applies only when it is
    /// strictly lower).
    pub fn floor_at(&self, height: u64) -> u64 {
        let mut floor = self.initial_floor;
        for &(activation, next) in &self.reductions {
            if height >= activation && next < floor {
                floor = next;
            }
        }
        floor
    }
}

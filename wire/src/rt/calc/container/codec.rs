//! Validate container invariants and encode or decode the canonical image.

use super::super::{PackError, PackReason};
use super::compute_layout;
use super::{
    profile_admitted, profile_has_compressed, profile_known, CalcContainer, CalcLayout,
    CalcSegment, CALC_MAGIC, CALC_MEM_KIB_ENGINE_MAX, CALC_MEM_KIB_MIN, CALC_VERSION, CODE_BASE,
    HEADER_LEN, IMAGE_ID_DOMAIN, MAX_SEGS, POLICY_PREFIX_LEN, SEG_HDR_LEN, SEG_R, SEG_W, SEG_X,
};
use crate::rt::{ItrErr, ItrErrCode, SpaceCap, VmrtRes};

fn err(t: &str) -> ItrErr {
    ItrErr::new(ItrErrCode::ContractError, t)
}

impl CalcContainer {
    fn validate_invariants(&self) -> Result<(), PackError> {
        if !profile_known(self.profile) {
            return Err(PackReason::IsaProfile.invalid("calc container unknown isa profile"));
        }
        if !profile_admitted(self.profile) {
            return Err(PackReason::IsaProfile
                .invalid("calc container isa profile not admitted (hash is not in v1)"));
        }
        if self.mem_kib < CALC_MEM_KIB_MIN || self.mem_kib > CALC_MEM_KIB_ENGINE_MAX {
            return Err(PackReason::Memory.invalid("calc container mem_kib out of range"));
        }
        if self.output_max == 0 {
            return Err(PackReason::Container.invalid("calc container io size invalid"));
        }
        if self.segs.is_empty() || self.segs.len() > MAX_SEGS {
            return Err(PackReason::SegmentLayout.invalid("calc container segment count invalid"));
        }
        let compressed = profile_has_compressed(self.profile);
        let code_align = if compressed { 2u64 } else { 4 };
        let mut prev_end = CODE_BASE;
        let mut has_x = false;
        let mut entry_in_x = false;
        for s in &self.segs {
            if s.flags & !(SEG_R | SEG_W | SEG_X) != 0 {
                return Err(
                    PackReason::SegmentLayout.invalid("calc container segment flags invalid")
                );
            }
            if s.flags & SEG_R == 0 {
                return Err(
                    PackReason::SegmentLayout.invalid("calc container segment is not readable")
                );
            }
            if s.flags & SEG_W != 0 && s.flags & SEG_X != 0 {
                return Err(PackReason::SegmentLayout.invalid("calc container W^X violated"));
            }
            if (s.data.len() as u32) > s.memsz {
                return Err(
                    PackReason::SegmentLayout.invalid("calc container filesz exceeds memsz")
                );
            }
            if s.memsz == 0 {
                return Err(PackReason::SegmentLayout.invalid("calc container empty segment"));
            }
            let start = s.vaddr as u64;
            let send = match start.checked_add(s.memsz as u64) {
                Some(e) => e,
                None => {
                    return Err(PackReason::SegmentLayout.invalid("calc container segment overflow"))
                }
            };
            if start < CODE_BASE {
                return Err(
                    PackReason::SegmentLayout.invalid("calc container segment below CODE_BASE")
                );
            }
            if start < prev_end {
                return Err(PackReason::SegmentLayout
                    .invalid("calc container segments overlap or unsorted"));
            }
            if s.flags & SEG_X != 0 {
                has_x = true;
                if s.filesz() != s.memsz {
                    return Err(PackReason::SegmentLayout
                        .invalid("calc container executable bss not allowed"));
                }
                if !(s.data.len() as u64).is_multiple_of(code_align) {
                    return Err(
                        PackReason::SegmentLayout.invalid("calc container code_len invalid")
                    );
                }
                // IALIGN: the segment BASE must satisfy the profile's fetch
                // alignment, not just its length — `push_stream` decodes by
                // segment-relative offset, so an unaligned vaddr would accept
                // instruction streams a spec-compliant RISC-V (and any zkVM)
                // faults on at fetch time.
                if !start.is_multiple_of(code_align) {
                    return Err(PackReason::SegmentLayout.invalid(if compressed {
                        "calc container code vaddr not 2-byte aligned"
                    } else {
                        "calc container code vaddr not 4-byte aligned"
                    }));
                }
                let entry_u = self.entry as u64;
                if entry_u >= start && entry_u < send {
                    entry_in_x = true;
                }
            }
            prev_end = send;
        }
        if !has_x {
            return Err(
                PackReason::SegmentLayout.invalid("calc container has no executable segment")
            );
        }
        let lay = self.layout();
        if !lay.fits() {
            return Err(
                PackReason::Memory.invalid("calc container memory overflows (io overlaps data)")
            );
        }
        if prev_end > lay.guest_end {
            return Err(PackReason::Memory.invalid("calc container segment overlaps host region"));
        }
        let entry_u = self.entry as u64;
        if !entry_in_x {
            return Err(PackReason::SegmentLayout.invalid("calc container entry outside code"));
        }
        if !entry_u.is_multiple_of(code_align) {
            return Err(PackReason::SegmentLayout.invalid(if compressed {
                "calc container entry not 2-byte aligned"
            } else {
                "calc container entry not 4-byte aligned"
            }));
        }
        Ok(())
    }

    pub fn validate_header(&self, cap: &SpaceCap) -> VmrtRes<()> {
        self.validate_for_pack(cap).map_err(Into::into)
    }

    pub(in crate::rt::calc) fn validate_for_pack(&self, cap: &SpaceCap) -> Result<(), PackError> {
        self.validate_invariants()?;
        if self.mem_kib > cap.calc_mem_kib_max {
            return Err(PackReason::Memory.invalid("calc verify: mem_kib exceeds chain cap"));
        }
        Ok(())
    }

    pub fn layout(&self) -> CalcLayout {
        compute_layout(
            self.guest_end(),
            self.input_max as u64,
            self.output_max as u64,
            self.mem_kib as u64 * 1024,
        )
    }

    pub fn image_id(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(IMAGE_ID_DOMAIN);
        match self.encode() {
            Ok(bytes) => h.update(&bytes),
            Err(_) => h.update(b"\xffencode-overflow"),
        }
        h.finalize().into()
    }

    pub fn encode(&self) -> VmrtRes<Vec<u8>> {
        let nseg = u8::try_from(self.segs.len())
            .map_err(|_| err("calc container segment count exceeds u8"))?;
        let mut payload = 0usize;
        for s in &self.segs {
            payload = payload
                .checked_add(s.data.len())
                .ok_or_else(|| err("calc container length overflow"))?;
        }
        let table = (self.segs.len())
            .checked_mul(SEG_HDR_LEN)
            .ok_or_else(|| err("calc container length overflow"))?;
        let capacity = HEADER_LEN
            .checked_add(table)
            .and_then(|n| n.checked_add(payload))
            .ok_or_else(|| err("calc container length overflow"))?;
        let mut out = Vec::with_capacity(capacity);
        out.extend_from_slice(&CALC_MAGIC);
        out.push(CALC_VERSION);
        out.push(self.profile);
        out.push(nseg);
        out.push(0);
        out.extend_from_slice(&self.mem_kib.to_be_bytes());
        out.extend_from_slice(&self.input_max.to_be_bytes());
        out.extend_from_slice(&self.output_max.to_be_bytes());
        out.extend_from_slice(&self.entry.to_be_bytes());
        debug_assert_eq!(out.len(), POLICY_PREFIX_LEN + 4);
        for s in &self.segs {
            let filesz = s.filesz();
            out.extend_from_slice(&s.vaddr.to_be_bytes());
            out.extend_from_slice(&filesz.to_be_bytes());
            out.extend_from_slice(&s.memsz.to_be_bytes());
            out.push(s.flags);
            out.extend_from_slice(&[0, 0, 0]);
        }
        for s in &self.segs {
            out.extend_from_slice(&s.data);
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<(Self, usize), ItrErr> {
        Self::decode_for_pack(bytes).map_err(Into::into)
    }

    pub(in crate::rt::calc) fn decode_for_pack(bytes: &[u8]) -> Result<(Self, usize), PackError> {
        let (c, used) = Self::decode_wire(bytes).map_err(|e| PackReason::Container.wrap(e))?;
        c.validate_invariants()?;
        Ok((c, used))
    }

    fn decode_wire(bytes: &[u8]) -> Result<(Self, usize), ItrErr> {
        if bytes.len() < HEADER_LEN {
            return Err(err("calc container too short"));
        }
        if bytes[0..4] != CALC_MAGIC {
            return Err(err("calc container magic mismatch"));
        }
        if bytes[4] != CALC_VERSION {
            return Err(err("calc container version mismatch"));
        }
        let profile = bytes[5];
        let nseg = bytes[6] as usize;
        if bytes[7] != 0 {
            return Err(err("calc container reserved header bytes must be zero"));
        }
        if nseg == 0 || nseg > MAX_SEGS {
            return Err(err("calc container segment count invalid"));
        }
        let mem_kib = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let input_max = u16::from_be_bytes([bytes[12], bytes[13]]);
        let output_max = u16::from_be_bytes([bytes[14], bytes[15]]);
        let entry = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let table = nseg
            .checked_mul(SEG_HDR_LEN)
            .ok_or_else(|| err("calc container length overflow"))?;
        let table_end = HEADER_LEN
            .checked_add(table)
            .ok_or_else(|| err("calc container length overflow"))?;
        if bytes.len() < table_end {
            return Err(err("calc container truncated payload"));
        }
        let mut segs = Vec::with_capacity(nseg);
        let mut data_off = table_end;
        for i in 0..nseg {
            let h = &bytes[HEADER_LEN + i * SEG_HDR_LEN..HEADER_LEN + (i + 1) * SEG_HDR_LEN];
            let vaddr = u32::from_be_bytes([h[0], h[1], h[2], h[3]]);
            let filesz = u32::from_be_bytes([h[4], h[5], h[6], h[7]]) as usize;
            let memsz = u32::from_be_bytes([h[8], h[9], h[10], h[11]]);
            let flags = h[12];
            if h[13] != 0 || h[14] != 0 || h[15] != 0 {
                return Err(err("calc container segment padding must be zero"));
            }
            let next = data_off
                .checked_add(filesz)
                .ok_or_else(|| err("calc container length overflow"))?;
            if bytes.len() < next {
                return Err(err("calc container truncated payload"));
            }
            segs.push(CalcSegment {
                vaddr,
                memsz,
                flags,
                data: bytes[data_off..next].to_vec(),
            });
            data_off = next;
        }
        if bytes.len() != data_off {
            return Err(err("calc container trailing bytes"));
        }
        let c = CalcContainer {
            profile,
            mem_kib,
            entry,
            segs,
            input_max,
            output_max,
        };
        Ok((c, data_off))
    }
}

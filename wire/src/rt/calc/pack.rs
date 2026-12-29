//! Package guest segments and validate the wire round trip against chain caps.

use super::{container, reject_image_len, verify, PackError, PackReason};
use crate::rt::{SpaceCap, VmrtRes};

/// Build a calc container from load segments, admitted against `cap`.
#[allow(clippy::too_many_arguments)]
pub fn pack_container(
    cap: &SpaceCap,
    profile: u8,
    mem_kib: u32,
    entry: u32,
    input_max: u16,
    output_max: u16,
    segs: Vec<container::CalcSegment>,
) -> VmrtRes<container::CalcContainer> {
    let c = container::CalcContainer {
        profile,
        mem_kib,
        entry,
        segs,
        input_max,
        output_max,
    };
    Ok(pack_verified(cap, c)?.0)
}

/// Keep exactly the bytes whose round trip and verification succeeded.
pub fn pack_verified(
    cap: &SpaceCap,
    c: container::CalcContainer,
) -> Result<(container::CalcContainer, Vec<u8>), PackError> {
    let bytes = c.encode().map_err(|e| PackReason::Container.wrap(e))?;
    reject_image_len(bytes.len(), cap).map_err(|e| PackReason::ImageSize.wrap(e))?;
    let (decoded, used) = container::CalcContainer::decode_for_pack(&bytes)?;
    if used != bytes.len() {
        return Err(PackReason::Container
            .invalid("calc pack: container round-trip did not consume all bytes"));
    }
    verify::verify_for_pack(&decoded, cap)?;
    Ok((decoded, bytes))
}

/// Pack a single RX blob at [`container::CODE_BASE`].
#[allow(clippy::too_many_arguments)]
pub fn pack_code(
    cap: &SpaceCap,
    profile: u8,
    mem_kib: u32,
    entry: u32,
    input_max: u16,
    output_max: u16,
    code: Vec<u8>,
) -> VmrtRes<container::CalcContainer> {
    pack_container(
        cap,
        profile,
        mem_kib,
        entry,
        input_max,
        output_max,
        vec![container::CalcSegment::rx(
            container::CODE_BASE as u32,
            code,
        )],
    )
}

/// Pack adjacent RX / R / RW blobs at [`container::CODE_BASE`]. Tests and
/// fixtures that still emit three regions use this; production packing is
/// [`crate::rt::calc::pack_elf`].
#[allow(clippy::too_many_arguments)]
pub fn pack_regions(
    cap: &SpaceCap,
    profile: u8,
    mem_kib: u32,
    entry: u32,
    input_max: u16,
    output_max: u16,
    code: Vec<u8>,
    rodata: Vec<u8>,
    init: Vec<u8>,
) -> VmrtRes<container::CalcContainer> {
    let c = container::CalcContainer::from_regions(
        profile, mem_kib, entry, code, rodata, init, input_max, output_max,
    );
    pack_container(cap, profile, mem_kib, entry, input_max, output_max, c.segs)
}

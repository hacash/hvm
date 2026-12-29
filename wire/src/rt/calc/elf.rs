//! Read ELF64 RISC-V segments, entry points and section metadata for packaging.

use super::container;
use super::verify;
use super::{pack::pack_verified, PackError, PackReason};
use crate::rt::{SpaceCap, VmrtRes};

/// Pack an ELF64 little-endian RISC-V (`e_machine` 243) image into a calc
/// container with an explicit `mem_kib`. Entry is the `calc_entry` symbol
/// when present, otherwise `e_entry`. `PT_LOAD` segments are stored as-is
/// (`memsz - filesz` is `.bss`).
pub fn pack_elf(
    cap: &SpaceCap,
    elf: &[u8],
    profile: u8,
    mem_kib: u32,
    input_max: u16,
    output_max: u16,
) -> VmrtRes<container::CalcContainer> {
    Ok(pack_elf_detailed(cap, elf, profile, Some(mem_kib), input_max, output_max)?.0)
}

/// [`pack_elf`] with the smallest `mem_kib` that fits the image, the guard
/// band, [`crate::rt::calc::CALC_STACK_SIZE`] and the declared IO regions.
pub fn pack_elf_min_mem(
    cap: &SpaceCap,
    elf: &[u8],
    profile: u8,
    input_max: u16,
    output_max: u16,
) -> VmrtRes<container::CalcContainer> {
    Ok(pack_elf_detailed(cap, elf, profile, None, input_max, output_max)?.0)
}

/// Package a deployable ELF once and return its verified wire bytes alongside
/// the decoded image. Tools may use the structured reason for a diagnostic.
/// `None` selects the smallest admissible memory window.
pub fn pack_elf_detailed(
    cap: &SpaceCap,
    elf: &[u8],
    profile: u8,
    mem_kib: Option<u32>,
    input_max: u16,
    output_max: u16,
) -> Result<(container::CalcContainer, Vec<u8>), PackError> {
    let c = elf_image(elf, profile, mem_kib, input_max, output_max)?;
    pack_verified(cap, c)
}

/// Load and verify an ELF for offline execution under the supplied limits.
/// This does not pack a contract body or check its `u16` wire length.
/// Deployable images must go through [`pack_elf`] or [`pack_elf_min_mem`].
/// `mem_kib = None` selects the smallest window for the image, stack and IO.
pub fn load_elf_direct(
    cap: &SpaceCap,
    elf: &[u8],
    profile: u8,
    mem_kib: Option<u32>,
    input_max: u16,
    output_max: u16,
) -> VmrtRes<container::CalcContainer> {
    let c = elf_image(elf, profile, mem_kib, input_max, output_max)?;
    verify::verify_container_with_cap(&c, cap)?;
    Ok(c)
}

fn elf_image(
    elf: &[u8],
    profile: u8,
    mem_kib: Option<u32>,
    input_max: u16,
    output_max: u16,
) -> Result<container::CalcContainer, PackError> {
    let parsed = parse_elf64_riscv(elf, profile)?;
    let mem_kib = match mem_kib {
        Some(k) => k,
        None => {
            let end = parsed
                .segs
                .iter()
                .map(|s| s.end())
                .max()
                .unwrap_or(container::CODE_BASE);
            container::min_mem_kib_for(end, input_max as u64, output_max as u64).ok_or_else(
                || {
                    PackReason::Memory
                        .invalid("calc elf: image cannot fit in the engine memory ceiling")
                },
            )?
        }
    };
    Ok(container::CalcContainer {
        profile,
        mem_kib,
        entry: parsed.entry,
        segs: parsed.segs,
        input_max,
        output_max,
    })
}

struct ParsedElf {
    entry: u32,
    segs: Vec<container::CalcSegment>,
}

struct ElfSec {
    name: String,
    typ: u32,
    offset: u64,
    size: u64,
    link: u32,
    entsize: u64,
}

fn elf_err(t: &str) -> PackError {
    PackReason::MalformedElf.invalid(t)
}

fn ru16(b: &[u8], o: usize) -> Result<u16, PackError> {
    let s = b
        .get(o..o + 2)
        .ok_or_else(|| elf_err("calc elf: truncated"))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}
fn ru32(b: &[u8], o: usize) -> Result<u32, PackError> {
    let s = b
        .get(o..o + 4)
        .ok_or_else(|| elf_err("calc elf: truncated"))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn ru64(b: &[u8], o: usize) -> Result<u64, PackError> {
    let s = b
        .get(o..o + 8)
        .ok_or_else(|| elf_err("calc elf: truncated"))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn cstr_at(buf: &[u8], off: u64) -> Result<String, PackError> {
    let off = usize::try_from(off).map_err(|_| elf_err("calc elf: name offset"))?;
    if off >= buf.len() {
        return Err(elf_err("calc elf: name offset"));
    }
    let end = buf[off..]
        .iter()
        .position(|&c| c == 0)
        .ok_or_else(|| elf_err("calc elf: unterminated name"))?;
    let bytes = &buf[off..off + end];
    Ok(std::str::from_utf8(bytes)
        .map_err(|_| elf_err("calc elf: name is not utf-8"))?
        .to_string())
}

fn sec_bytes<'a>(elf: &'a [u8], sec: &ElfSec) -> Result<&'a [u8], PackError> {
    let off = usize::try_from(sec.offset).map_err(|_| elf_err("calc elf: section offset"))?;
    let len = usize::try_from(sec.size).map_err(|_| elf_err("calc elf: section size"))?;
    elf.get(off..off + len)
        .ok_or_else(|| elf_err("calc elf: section out of file"))
}

fn parse_elf64_riscv(elf: &[u8], profile: u8) -> Result<ParsedElf, PackError> {
    if elf.len() < 64 || elf.get(..4) != Some(b"\x7fELF") {
        return Err(elf_err("calc elf: bad magic"));
    }
    if elf[4] != 2 {
        return Err(elf_err("calc elf: not ELF64"));
    }
    if elf[5] != 1 {
        return Err(elf_err("calc elf: not little-endian"));
    }
    let e_type = ru16(elf, 16)?;
    if e_type != 2 {
        return Err(PackReason::Linkage.invalid("calc elf: not ET_EXEC"));
    }
    let e_machine = ru16(elf, 18)?;
    if e_machine != 243 {
        return Err(elf_err("calc elf: e_machine is not EM_RISCV"));
    }
    const EF_RISCV_RVC: u32 = 0x0001;
    let e_flags = ru32(elf, 48)?;
    if e_flags & EF_RISCV_RVC != 0 && !container::profile_has_compressed(profile) {
        return Err(
            PackReason::IsaProfile.invalid("calc elf: EF_RISCV_RVC set but profile has no C")
        );
    }
    let e_entry = ru64(elf, 24)?;
    let e_shoff = ru64(elf, 40)?;
    let e_shentsize = ru16(elf, 58)? as u64;
    let e_shnum = ru16(elf, 60)? as usize;
    let e_shstrndx = ru16(elf, 62)? as usize;
    // Section headers are optional. A stripped PT_LOAD-only ELF packs via
    // `e_entry`. Relocs and `calc_entry` are read when the table is present.
    let mut sections: Vec<ElfSec> = Vec::new();
    if e_shoff != 0 && e_shnum != 0 {
        if e_shentsize < 64 {
            return Err(elf_err("calc elf: truncated section headers"));
        }
        if e_shstrndx >= e_shnum {
            return Err(elf_err("calc elf: bad shstrndx"));
        }
        sections.reserve(e_shnum);
        for i in 0..e_shnum {
            let base = e_shoff
                .checked_add(
                    (i as u64)
                        .checked_mul(e_shentsize)
                        .ok_or_else(|| elf_err("calc elf: shoff"))?,
                )
                .ok_or_else(|| elf_err("calc elf: shoff"))?;
            let base = usize::try_from(base).map_err(|_| elf_err("calc elf: shoff"))?;
            let hdr = elf
                .get(base..base + 64)
                .ok_or_else(|| elf_err("calc elf: truncated section header"))?;
            sections.push(ElfSec {
                name: String::new(),
                typ: ru32(hdr, 4)?,
                offset: ru64(hdr, 24)?,
                size: ru64(hdr, 32)?,
                link: ru32(hdr, 40)?,
                entsize: ru64(hdr, 56)?,
            });
        }
        let shstr = sec_bytes(elf, &sections[e_shstrndx])?.to_vec();
        for (i, sec) in sections.iter_mut().enumerate() {
            let base = e_shoff
                .checked_add(
                    (i as u64)
                        .checked_mul(e_shentsize)
                        .ok_or_else(|| elf_err("calc elf: shoff"))?,
                )
                .ok_or_else(|| elf_err("calc elf: shoff"))?;
            let base = usize::try_from(base).map_err(|_| elf_err("calc elf: shoff"))?;
            let name_off = ru32(elf, base)?;
            sec.name = cstr_at(&shstr, name_off as u64)?;
        }
        const SHT_RELA: u32 = 4;
        const SHT_REL: u32 = 9;
        for sec in &sections {
            if sec.typ == SHT_REL || sec.typ == SHT_RELA {
                return Err(
                    PackReason::Relocation.invalid("calc elf: relocation section not allowed")
                );
            }
        }
    }

    let e_phoff = ru64(elf, 32)?;
    let e_phentsize = ru16(elf, 54)? as u64;
    let e_phnum = ru16(elf, 56)? as usize;
    if e_phoff == 0 || e_phnum == 0 || e_phentsize < 56 {
        return Err(PackReason::SegmentLayout.invalid("calc elf: missing program headers"));
    }
    const PT_LOAD: u32 = 1;
    const PT_DYNAMIC: u32 = 2;
    const PT_INTERP: u32 = 3;
    const PT_TLS: u32 = 7;
    let mut segs = Vec::new();
    for i in 0..e_phnum {
        let base = e_phoff
            .checked_add(
                (i as u64)
                    .checked_mul(e_phentsize)
                    .ok_or_else(|| elf_err("calc elf: phoff"))?,
            )
            .ok_or_else(|| elf_err("calc elf: phoff"))?;
        let base = usize::try_from(base).map_err(|_| elf_err("calc elf: phoff"))?;
        let hdr = elf
            .get(base..base + 56)
            .ok_or_else(|| elf_err("calc elf: truncated phdr"))?;
        let p_type = ru32(hdr, 0)?;
        let p_flags = ru32(hdr, 4)?;
        let p_offset = ru64(hdr, 8)?;
        let p_vaddr = ru64(hdr, 16)?;
        let p_filesz = ru64(hdr, 32)?;
        let p_memsz = ru64(hdr, 40)?;
        match p_type {
            PT_LOAD => {}
            PT_DYNAMIC | PT_INTERP | PT_TLS => {
                return Err(PackReason::Linkage.invalid("calc elf: dynamic/interp/tls not allowed"));
            }
            _ => continue,
        }
        if p_memsz == 0 {
            continue;
        }
        let vaddr = u32::try_from(p_vaddr)
            .map_err(|_| PackReason::SegmentLayout.invalid("calc elf: p_vaddr exceeds u32"))?;
        let memsz = u32::try_from(p_memsz)
            .map_err(|_| PackReason::SegmentLayout.invalid("calc elf: p_memsz exceeds u32"))?;
        let filesz =
            usize::try_from(p_filesz).map_err(|_| elf_err("calc elf: p_filesz exceeds usize"))?;
        if filesz as u64 > p_memsz {
            return Err(elf_err("calc elf: p_filesz exceeds p_memsz"));
        }
        let off = usize::try_from(p_offset).map_err(|_| elf_err("calc elf: p_offset"))?;
        let data = if filesz == 0 {
            Vec::new()
        } else {
            elf.get(off..off + filesz)
                .ok_or_else(|| elf_err("calc elf: PT_LOAD out of file"))?
                .to_vec()
        };
        let mut flags = (p_flags & 0x7) as u8;
        flags |= container::SEG_R;
        if flags & container::SEG_X != 0 && filesz as u32 != memsz {
            return Err(
                PackReason::SegmentLayout.invalid("calc elf: executable PT_LOAD cannot have bss")
            );
        }
        if flags & container::SEG_W != 0 && flags & container::SEG_X != 0 {
            return Err(PackReason::SegmentLayout.invalid("calc elf: W^X violated"));
        }
        segs.push(container::CalcSegment {
            vaddr,
            memsz,
            flags,
            data,
        });
    }
    segs.sort_by_key(|s| s.vaddr);
    if segs.is_empty() {
        return Err(PackReason::SegmentLayout.invalid("calc elf: no PT_LOAD segments"));
    }

    let mut entry = u32::try_from(e_entry)
        .map_err(|_| PackReason::SegmentLayout.invalid("calc elf: e_entry exceeds u32"))?;
    if let Some(symtab) = sections.iter().find(|s| s.name == ".symtab") {
        let str_idx = symtab.link as usize;
        let strtab = sections
            .get(str_idx)
            .ok_or_else(|| elf_err("calc elf: bad strtab"))?;
        let strbytes = sec_bytes(elf, strtab)?;
        let syms = sec_bytes(elf, symtab)?;
        let entsize = if symtab.entsize == 0 {
            24
        } else {
            symtab.entsize as usize
        };
        if entsize >= 24 {
            let mut off = 0;
            while off + entsize <= syms.len() {
                let name_off = ru32(syms, off)?;
                let value = ru64(syms, off + 8)?;
                if let Ok(name) = cstr_at(strbytes, name_off as u64) {
                    if name == "calc_entry" {
                        entry = u32::try_from(value).map_err(|_| {
                            PackReason::SegmentLayout.invalid("calc elf: calc_entry exceeds u32")
                        })?;
                        break;
                    }
                }
                off += entsize;
            }
        }
    }

    Ok(ParsedElf { entry, segs })
}

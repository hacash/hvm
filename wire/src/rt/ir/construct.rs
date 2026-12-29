//! Build IR trees from literals, opcodes, local slots and user calls.

use super::{
    IRNodeDouble, IRNodeEmpty, IRNodeLeaf, IRNodeParam1, IRNodeParam1Single, IRNodeParam2,
    IRNodeParams, IRNodeParamsSingle, IRNodeQuad, IRNodeSingle, IR,
};
use crate::rt::callsite::encode_user_call_site;
use crate::rt::{trim_leading_zero_bytes, Bytecode, CallSpec, ValueTy};
use field::{Address, Encode};
use std::iter;
use sys::Ret;

pub fn push_empty<X>() -> Box<IR<X>> {
    mk_empty()
}

pub fn push_nil<X>() -> Box<IR<X>> {
    use Bytecode::*;
    push_inst(PNIL)
}

fn mk_empty<X>() -> Box<IR<X>> {
    IR::boxed_from(IRNodeEmpty {})
}

fn mk_leaf<X>(hrtv: bool, inst: Bytecode, text: String) -> Box<IR<X>> {
    IR::boxed_from(IRNodeLeaf { hrtv, inst, text })
}

fn mk_p1<X>(hrtv: bool, inst: Bytecode, para: u8, text: String) -> Box<IR<X>> {
    IR::boxed_from(IRNodeParam1 {
        hrtv,
        inst,
        para,
        text,
    })
}

fn mk_p2<X>(hrtv: bool, inst: Bytecode, para: [u8; 2]) -> Box<IR<X>> {
    IR::boxed_from(IRNodeParam2 { hrtv, inst, para })
}

fn mk_ps<X>(hrtv: bool, inst: Bytecode, para: Vec<u8>) -> Box<IR<X>> {
    IR::boxed_from(IRNodeParams { hrtv, inst, para })
}

fn mk_1<X>(hrtv: bool, inst: Bytecode, subx: Box<IR<X>>) -> Box<IR<X>> {
    IR::boxed_from(IRNodeSingle { hrtv, inst, subx })
}

fn mk_1p<X>(hrtv: bool, inst: Bytecode, para: u8, subx: Box<IR<X>>) -> Box<IR<X>> {
    IR::boxed_from(IRNodeParam1Single {
        hrtv,
        inst,
        para,
        subx,
    })
}

fn mk_ps1<X>(hrtv: bool, inst: Bytecode, para: Vec<u8>, subx: Box<IR<X>>) -> Box<IR<X>> {
    IR::boxed_from(IRNodeParamsSingle {
        hrtv,
        inst,
        para,
        subx,
    })
}

fn mk_2<X>(hrtv: bool, inst: Bytecode, subx: Box<IR<X>>, suby: Box<IR<X>>) -> Box<IR<X>> {
    IR::boxed_from(IRNodeDouble {
        hrtv,
        inst,
        subx,
        suby,
    })
}

fn mk_4<X>(
    hrtv: bool,
    inst: Bytecode,
    subx: Box<IR<X>>,
    suby: Box<IR<X>>,
    subz: Box<IR<X>>,
    subw: Box<IR<X>>,
) -> Box<IR<X>> {
    IR::boxed_from(IRNodeQuad {
        hrtv,
        inst,
        subx,
        suby,
        subz,
        subw,
    })
}

pub fn push_inst_noret<X>(inst: Bytecode) -> Box<IR<X>> {
    mk_leaf(false, inst, String::new())
}

pub fn push_inst<X>(inst: Bytecode) -> Box<IR<X>> {
    mk_leaf(true, inst, String::new())
}

pub fn push_single<X>(inst: Bytecode, subx: Box<IR<X>>) -> Box<IR<X>> {
    mk_1(true, inst, subx)
}

pub fn push_single_noret<X>(inst: Bytecode, subx: Box<IR<X>>) -> Box<IR<X>> {
    mk_1(false, inst, subx)
}

pub fn push_single_p1<X>(inst: Bytecode, para: u8, subx: Box<IR<X>>) -> Box<IR<X>> {
    mk_1p(false, inst, para, subx)
}

pub fn push_single_p1_hr<X>(hrtv: bool, inst: Bytecode, para: u8, subx: Box<IR<X>>) -> Box<IR<X>> {
    mk_1p(hrtv, inst, para, subx)
}

pub fn push_double<X>(inst: Bytecode, subx_inst: Bytecode, suby_inst: Bytecode) -> Box<IR<X>> {
    mk_2(false, inst, push_inst(subx_inst), push_inst(suby_inst))
}

pub fn push_double_box<X>(inst: Bytecode, subx: Box<IR<X>>, suby: Box<IR<X>>) -> Box<IR<X>> {
    mk_2(false, inst, subx, suby)
}

pub fn push_quad_box<X>(
    inst: Bytecode,
    subx: Box<IR<X>>,
    suby: Box<IR<X>>,
    subz: Box<IR<X>>,
    subw: Box<IR<X>>,
) -> Box<IR<X>> {
    mk_4(false, inst, subx, suby, subz, subw)
}

pub fn push_local_get<X>(i: u8, text: String) -> Box<IR<X>> {
    use Bytecode::*;
    match i {
        0 => mk_leaf(true, GET0, text),
        1 => mk_leaf(true, GET1, text),
        2 => mk_leaf(true, GET2, text),
        3 => mk_leaf(true, GET3, text),
        _ => mk_p1(true, GET, i, text),
    }
}

pub fn push_num<X>(n: u128) -> Box<IR<X>> {
    use Bytecode::*;
    macro_rules! push_uint {
        ($n:expr, $t:expr) => {{
            let be = $n.to_be_bytes();
            let buf = trim_leading_zero_bytes(&be);
            let numv = iter::once(buf.len() as u8)
                .chain(buf.iter().copied())
                .collect::<Vec<_>>();
            mk_1(true, $t, mk_ps(true, PBUF, numv))
        }};
    }

    match n {
        0 => push_inst(P0),
        1 => push_inst(P1),
        2 => push_inst(P2),
        3 => push_inst(P3),
        4..=255 => mk_p1(true, PU8, n as u8, String::new()),
        256..=65535 => mk_p2(true, PU16, (n as u16).to_be_bytes()),
        65536..=4294967295 => push_uint!(n, CU32),
        4294967296..=18446744073709551615 => push_uint!(n, CU64),
        _ => push_uint!(n, CU128),
    }
}

pub fn push_addr<X>(a: Address) -> Box<IR<X>> {
    use Bytecode::*;
    let mut para = Vec::with_capacity(1 + a.size());
    para.push(Address::SIZE as u8);
    a.encode_to(&mut para);
    push_single_p1_hr(true, CTO, ValueTy::Address as u8, mk_ps(true, PBUF, para))
}

pub fn push_bytes<X>(b: &[u8]) -> Ret<Box<IR<X>>> {
    use Bytecode::*;
    let bl = b.len();
    if bl == 0 {
        return Ok(push_inst(PNBUF));
    }
    if bl > u16::MAX as usize {
        return errf!("bytes data too long");
    }
    let (inst, mut para) = if bl > u8::MAX as usize {
        (PBUFL, (bl as u16).to_be_bytes().to_vec())
    } else {
        (PBUF, vec![bl as u8])
    };
    para.extend_from_slice(b);
    Ok(mk_ps(true, inst, para))
}

pub fn push_user_invoke<X>(call: CallSpec, subx: Box<IR<X>>) -> Ret<Box<IR<X>>> {
    if !matches!(call, CallSpec::Invoke { .. }) {
        return errf!("invoke call spec required");
    }
    let (inst, para) = encode_user_call_site(call);
    Ok(mk_ps1(true, inst, para, subx))
}

pub fn push_user_splice<X>(call: CallSpec, subx: Box<IR<X>>) -> Ret<Box<IR<X>>> {
    if !matches!(call, CallSpec::Splice { .. }) {
        return errf!("splice call spec required");
    }
    let (inst, para) = encode_user_call_site(call);
    Ok(mk_ps1(false, inst, para, subx))
}

pub fn drop_irblock_wrap(mut serialized: Vec<u8>) -> Ret<Vec<u8>> {
    if serialized.len() < 3 {
        return errf!("invalid serialized IR: length {} < 3", serialized.len());
    }
    let op = serialized[0];
    if op != Bytecode::IRBLOCK as u8 && op != Bytecode::IRBLOCKR as u8 {
        return errf!(
            "invalid serialized IR: expected IRBLOCK/IRBLOCKR header, got opcode {}",
            op
        );
    }
    Ok(serialized.split_off(3))
}

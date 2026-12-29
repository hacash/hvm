//! FIN and multi-argument instructions with a one-byte immediate.
use super::{IRExtension, IRNodeParam1Double, IRNodeParam1Quad, IRNodeParam1Triple, IR};
use crate::itr_err_fmt;
use crate::rt::ItrErrCode::*;
use crate::rt::{fin_spec_lookup, is_fin_family, Bytecode, VmrtErr, VmrtRes};
use std::convert::Infallible;
pub fn validate_param1_multi_arity(inst: Bytecode, para: u8, hrtv: bool, argc: usize) -> VmrtErr {
    if !is_fin_family(inst) {
        return Ok(());
    }
    let spec = fin_spec_lookup(inst, para)?;
    let expected_argc = spec.argc()? as usize;
    if expected_argc != argc {
        return itr_err_fmt!(
            InstInvalid,
            "FIN IR argc mismatch: expected {} got {} for {:?}",
            expected_argc,
            argc,
            inst
        );
    }
    if !hrtv {
        return itr_err_fmt!(
            InstInvalid,
            "FIN IR return flag mismatch: expected hrtv=true for {:?}",
            inst
        );
    }
    Ok(())
}
pub fn validate_param1_multi_node<X: IRExtension>(
    inst: Bytecode,
    para: u8,
    hrtv: bool,
    args: &[&IR<X>],
) -> VmrtErr {
    validate_param1_multi_arity(inst, para, hrtv, args.len())?;
    if !is_fin_family(inst) {
        return Ok(());
    }
    for arg in args {
        if !arg.hasretval() {
            return itr_err_fmt!(InstInvalid, "FIN IR arg must have a return value");
        }
    }
    Ok(())
}
pub struct Param1MultiParts<'a, X = Infallible> {
    pub inst: Bytecode,
    pub para: u8,
    pub args: Vec<&'a IR<X>>,
}

pub fn param1_multi_parts<'a, X>(node: &'a IR<X>) -> Option<Param1MultiParts<'a, X>> {
    if let Some(n) = node.as_param1_double() {
        return Some(Param1MultiParts {
            inst: n.inst,
            para: n.para,
            args: vec![&*n.subx, &*n.suby],
        });
    }
    if let Some(n) = node.as_param1_triple() {
        return Some(Param1MultiParts {
            inst: n.inst,
            para: n.para,
            args: vec![&*n.subx, &*n.suby, &*n.subz],
        });
    }
    if let Some(n) = node.as_param1_quad() {
        return Some(Param1MultiParts {
            inst: n.inst,
            para: n.para,
            args: vec![&*n.subx, &*n.suby, &*n.subz, &*n.subw],
        });
    }
    None
}
pub fn build_param1_multi_node<X: IRExtension>(
    hrtv: bool,
    inst: Bytecode,
    para: u8,
    argvs: Vec<Box<IR<X>>>,
) -> VmrtRes<Box<IR<X>>> {
    {
        let args = argvs.iter().map(|n| &**n as &IR<X>).collect::<Vec<_>>();
        validate_param1_multi_node(inst, para, hrtv, &args)?;
    }
    let argc = argvs.len();
    let mut argvs = argvs.into_iter();
    let node: Box<IR<X>> = match argc {
        2 => IR::boxed_from(IRNodeParam1Double {
            hrtv,
            inst,
            para,
            subx: argvs.next().unwrap(),
            suby: argvs.next().unwrap(),
        }),
        3 => IR::boxed_from(IRNodeParam1Triple {
            hrtv,
            inst,
            para,
            subx: argvs.next().unwrap(),
            suby: argvs.next().unwrap(),
            subz: argvs.next().unwrap(),
        }),
        4 => IR::boxed_from(IRNodeParam1Quad {
            hrtv,
            inst,
            para,
            subx: argvs.next().unwrap(),
            suby: argvs.next().unwrap(),
            subz: argvs.next().unwrap(),
            subw: argvs.next().unwrap(),
        }),
        _ => {
            return itr_err_fmt!(
                InstInvalid,
                "invalid param1 multi IR node argc {} for {:?}",
                argc,
                inst
            )
        }
    };
    Ok(node)
}

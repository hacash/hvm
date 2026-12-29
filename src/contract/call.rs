//! Build an external call payload for a transaction.

use crate::contract_vm::ContractMainCallLeg;
use sys::{errf, Ret};
use vmwire::rt::{code_conf_bytecode, Bytecode::*, FnSign, Value, ValueTy, MAX_FUNC_PARAM_LEN};

fn push_bytes(out: &mut Vec<u8>, buf: &[u8]) -> sys::Rerr {
    if let Ok(len) = u8::try_from(buf.len()) {
        out.extend([PBUF as u8, len]);
    } else {
        let len = u16::try_from(buf.len()).map_err(|_| errf!("argument too long"))?;
        out.push(PBUFL as u8);
        out.extend(len.to_be_bytes());
    }
    out.extend_from_slice(buf);
    Ok(())
}

/// Build an external call against the given index in a transaction address list.
pub fn external_call(index: u8, sign: FnSign, args: &[Value]) -> Ret<ContractMainCallLeg> {
    if args.len() > MAX_FUNC_PARAM_LEN {
        return Err(errf!("too many call parameters"));
    }
    let mut codes = Vec::new();
    for arg in args {
        match arg {
            Value::Nil => codes.push(PNIL as u8),
            Value::Bool(v) => codes.push(if *v { PTRUE } else { PFALSE } as u8),
            Value::U8(n) => codes.extend([PU8 as u8, *n]),
            Value::U16(n) => {
                codes.push(PU16 as u8);
                codes.extend(n.to_be_bytes())
            }
            Value::U32(n) => {
                push_bytes(&mut codes, &n.to_be_bytes())?;
                codes.push(CU32 as u8)
            }
            Value::U64(n) => {
                push_bytes(&mut codes, &n.to_be_bytes())?;
                codes.push(CU64 as u8)
            }
            Value::U128(n) => {
                push_bytes(&mut codes, &n.to_be_bytes())?;
                codes.push(CU128 as u8)
            }
            Value::Bytes(buf) => push_bytes(&mut codes, buf)?,
            Value::Address(addr) => {
                push_bytes(&mut codes, addr.as_ref())?;
                codes.extend([CTO as u8, ValueTy::Address as u8])
            }
            _ => return Err(errf!("expected scalar argument")),
        }
    }
    match args.len() {
        0 => codes.push(PNIL as u8),
        1 => {}
        n => codes.extend([PU8 as u8, n as u8, PACKTUPLE as u8]),
    }
    codes.extend([CALLEXT as u8, index]);
    codes.extend(sign);
    codes.push(RET as u8);
    Ok(ContractMainCallLeg {
        codeconf: code_conf_bytecode(),
        codes,
    })
}

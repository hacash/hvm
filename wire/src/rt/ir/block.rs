//! Lists, statement and value blocks, and embedded instruction fragments.
use super::{verify_ir_bytecode_stream_fragment, IRExtension, IR};
use crate::itr_err_fmt;
use crate::rt::Bytecode::*;
use crate::rt::ItrErrCode::*;
use crate::rt::{Bytecode, VmrtRes};
use std::convert::Infallible;
use sys::Ret;

#[derive(Default, Debug, Clone)]
pub struct IRNodeBytecodes {
    pub codes: Vec<u8>,
}

impl IRNodeBytecodes {
    pub fn subs(&self) -> usize {
        0
    }
    pub fn hasretval(&self) -> bool {
        false
    }
    pub fn bytecode(&self) -> u8 {
        IRBYTECODE as u8
    }
    pub fn print(&self) -> String {
        let codes = format!("0x{}", sys::ToHex::to_hex(self.codes.as_slice()));
        format!("bytecode {{ {} }}", codes)
    }

    /// Both decoding and in-memory builders require a bounded fragment with
    /// complete instructions and no IR-only operations or absolute jumps.
    pub fn new(codes: Vec<u8>) -> VmrtRes<Self> {
        if codes.len() > u16::MAX as usize {
            return itr_err_fmt!(CompileError, "IRNodeBytecodes payload too long");
        }
        verify_ir_bytecode_stream_fragment(&codes)?;
        Ok(Self { codes })
    }
}

#[derive(Debug, Clone)]
pub struct IRNodeArray<X = Infallible> {
    pub subs: Vec<Box<IR<X>>>,
    pub inst: Bytecode,
}

impl<X> Default for IRNodeArray<X> {
    fn default() -> Self {
        Self::new_list()
    }
}

impl<X> std::ops::Deref for IRNodeArray<X> {
    type Target = Vec<Box<IR<X>>>;
    fn deref(&self) -> &Vec<Box<IR<X>>> {
        &self.subs
    }
}

impl<X> std::ops::DerefMut for IRNodeArray<X> {
    fn deref_mut(&mut self) -> &mut Vec<Box<IR<X>>> {
        &mut self.subs
    }
}

impl<X: IRExtension> IRNodeArray<X> {
    pub fn subs(&self) -> usize {
        self.subs.len()
    }
    pub fn hasretval(&self) -> bool {
        // I-4 return-value contract: IRBLOCK never yields a value (pops children), IRBLOCKR
        // yields the last child's value, IRLIST yields its last child's value if it has one.
        match self.inst {
            Bytecode::IRBLOCK => false,
            _ => match self.subs.last() {
                None => false,
                Some(s) => s.hasretval(),
            },
        }
    }
    pub fn bytecode(&self) -> u8 {
        self.inst as u8
    }
    pub fn print(&self) -> String {
        let num = self.subs.len();
        if num == 0 {
            return format!("{:?} {}:", self.inst, num);
        }
        let mut buf = format!("{:?} {}:\n", self.inst, num);
        for a in &self.subs {
            buf.push_str(&a.print());
            buf.push('\n');
        }
        buf.pop();
        buf
    }
}

impl<X> IRNodeArray<X> {
    pub fn new_list() -> Self {
        Self {
            subs: vec![],
            inst: Bytecode::IRLIST,
        }
    }
    pub fn new_block() -> Self {
        Self {
            subs: vec![],
            inst: Bytecode::IRBLOCK,
        }
    }
    pub fn new_block_expr() -> Self {
        Self {
            subs: vec![],
            inst: Bytecode::IRBLOCKR,
        }
    }
    pub fn with_opcode(inst: Bytecode) -> Self {
        Self { subs: vec![], inst }
    }
    pub fn with_capacity(n: usize, inst: Bytecode) -> Ret<Self> {
        if n > u16::MAX as usize {
            return errf!("IRNodeArray length cannot exceed {}", u16::MAX);
        }
        Ok(Self {
            subs: Vec::with_capacity(n),
            inst,
        })
    }
    pub fn from_vec(subs: Vec<Box<IR<X>>>, inst: Bytecode) -> Ret<Self> {
        if subs.len() > u16::MAX as usize {
            return errf!("IRNodeArray length cannot exceed {}", u16::MAX);
        }
        Ok(Self { subs, inst })
    }
    pub fn into_vec(self) -> Vec<Box<IR<X>>> {
        self.subs
    }
    pub fn boxed(self) -> Box<IR<X>> {
        IR::Array(self).boxed()
    }
    pub fn into_one(mut self) -> Box<IR<X>> {
        self.subs.pop().unwrap()
    }
    pub fn set_inst(&mut self, inst: Bytecode) {
        self.inst = inst;
    }
}

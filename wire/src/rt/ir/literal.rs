//! Literal operands used by instruction builders.
use super::IR;
use crate::rt::Bytecode;

#[derive(Debug, Clone)]
pub struct IRNodeLeaf {
    pub inst: Bytecode,
    pub text: String,
}

impl IRNodeLeaf {
    pub fn return_value(&self) -> bool {
        self.inst.return_value()
    }
    pub fn bytecode(&self) -> u8 {
        self.inst as u8
    }
    pub fn print(&self) -> String {
        format!("{:?}", self.inst)
    }
    pub fn nop() -> Self {
        Self {
            inst: Bytecode::NOP,
            text: "".to_owned(),
        }
    }
    pub fn notext(inst: Bytecode) -> Self {
        Self {
            inst,
            text: "".to_owned(),
        }
    }
    pub fn nop_box<X>() -> Box<IR<X>> {
        Self::nop().boxed()
    }
    pub fn as_text(&self) -> &String {
        &self.text
    }
}

#[derive(Debug, Clone)]
pub struct IRNodeParam1 {
    pub inst: Bytecode,
    pub para: u8,
    pub text: String,
}

impl IRNodeParam1 {
    pub fn return_value(&self) -> bool {
        self.inst.return_value()
    }
    pub fn bytecode(&self) -> u8 {
        self.inst as u8
    }
    pub fn print(&self) -> String {
        format!("{:?} {}", self.inst, self.para)
    }
    pub fn into_text(self) -> String {
        self.text
    }
    pub fn to_text(&self) -> String {
        self.text.clone()
    }
    pub fn as_text(&self) -> &String {
        &self.text
    }
}

#[derive(Debug, Clone)]
pub struct IRNodeParam2 {
    pub inst: Bytecode,
    pub para: [u8; 2],
}

impl IRNodeParam2 {
    pub fn return_value(&self) -> bool {
        self.inst.return_value()
    }
    pub fn bytecode(&self) -> u8 {
        self.inst as u8
    }
    pub fn print(&self) -> String {
        format!("{:?} {} {}", self.inst, self.para[0], self.para[1])
    }
}

#[derive(Debug, Clone)]
pub struct IRNodeParams {
    pub inst: Bytecode,
    pub para: Vec<u8>,
}

impl IRNodeParams {
    pub fn return_value(&self) -> bool {
        self.inst.return_value()
    }
    pub fn bytecode(&self) -> u8 {
        self.inst as u8
    }
    pub fn print(&self) -> String {
        let parastr = sys::ToHex::to_hex(self.para.as_slice());
        format!("{:?} 0x{}", self.inst, parastr)
    }
}

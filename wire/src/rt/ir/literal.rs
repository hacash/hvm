//! Leaf instructions, immediate parameters and empty operands.

use super::IR;
use crate::rt::Bytecode;

#[derive(Debug, Clone)]
pub struct IRNodeEmpty {}

impl IRNodeEmpty {
    pub fn hasretval(&self) -> bool {
        false
    }
    pub fn bytecode(&self) -> u8 {
        0
    }
    pub fn is_serialization_elided(&self) -> bool {
        true
    }
    pub fn print(&self) -> String {
        String::new()
    }
}

/// An IRLIST result surviving a consuming guard on a duplicate value.
/// This in-memory marker emits no instruction and has no wire encoding.
#[derive(Debug, Clone)]
pub struct IRNodeTopStackValue {}

impl IRNodeTopStackValue {
    pub fn hasretval(&self) -> bool {
        true
    }

    pub fn bytecode(&self) -> u8 {
        0
    }

    pub fn print(&self) -> String {
        "<TopStackValue>".to_string()
    }
}

#[derive(Debug, Clone)]
pub struct IRNodeLeaf {
    pub hrtv: bool,
    pub inst: Bytecode,
    pub text: String,
}

impl IRNodeLeaf {
    pub fn hasretval(&self) -> bool {
        self.hrtv
    }
    pub fn bytecode(&self) -> u8 {
        self.inst as u8
    }
    pub fn print(&self) -> String {
        format!("{:?}", self.inst)
    }
    pub fn nop() -> Self {
        Self {
            hrtv: false,
            inst: Bytecode::NOP,
            text: "".to_owned(),
        }
    }
    pub fn notext(hrtv: bool, inst: Bytecode) -> Self {
        Self {
            hrtv,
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
    pub hrtv: bool,
    pub inst: Bytecode,
    pub para: u8,
    pub text: String,
}

impl IRNodeParam1 {
    pub fn hasretval(&self) -> bool {
        self.hrtv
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
    pub hrtv: bool,
    pub inst: Bytecode,
    pub para: [u8; 2],
}

impl IRNodeParam2 {
    pub fn hasretval(&self) -> bool {
        self.hrtv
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
    pub hrtv: bool,
    pub inst: Bytecode,
    pub para: Vec<u8>,
}

impl IRNodeParams {
    pub fn hasretval(&self) -> bool {
        self.hrtv
    }
    pub fn bytecode(&self) -> u8 {
        self.inst as u8
    }
    pub fn print(&self) -> String {
        let parastr = sys::ToHex::to_hex(self.para.as_slice());
        format!("{:?} 0x{}", self.inst, parastr)
    }
}

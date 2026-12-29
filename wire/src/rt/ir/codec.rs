//! Prefix encoding for closed trees and a diagnostic tree printer shared with
//! frontends. The arity of IRLEAVE is determined by the referenced block.
use super::position::{leave_target, Position};
use super::{
    param1_multi_parts, validate_param1_multi_node, verify_ir_bytecode_stream_fragment,
    IRExtension, IRNodeArray, VmIR, IR,
};
use crate::itr_err_fmt;
use crate::rt::Bytecode::*;
use crate::rt::ItrErrCode::{CompileError, InstInvalid};
use crate::rt::{Bytecode, VmrtErr, VmrtRes};
use std::fmt::Write;

impl<X: IRExtension> IR<X> {
    pub fn print(&self) -> String {
        let mut out = match self {
            Self::Array(n) => return n.print(),
            Self::Empty(n) => return n.print(),
            Self::TopStackValue(n) => return n.print(),
            Self::Leaf(n) => return n.print(),
            Self::Param1(n) => return n.print(),
            Self::Param2(n) => return n.print(),
            Self::Params(n) => return n.print(),
            Self::Bytecodes(n) => return n.print(),
            Self::Ext(x) => return x.print(),
            Self::Leave { depth, .. } => format!("IRLEAVE {depth}"),
            Self::Param1Single(n) => format!("{:?} {}", n.inst, n.para),
            Self::Param1Double(n) => format!("{:?} {}", n.inst, n.para),
            Self::Param1Triple(n) => format!("{:?} {}", n.inst, n.para),
            Self::Param1Quad(n) => format!("{:?} {}", n.inst, n.para),
            Self::Param2Single(n) => format!("{:?} 0x{}", n.inst, sys::ToHex::to_hex(&n.para[..])),
            Self::ParamsSingle(n) => {
                format!("{:?} 0x{}", n.inst, sys::ToHex::to_hex(n.para.as_slice()))
            }
            Self::Single(n) => format!("{:?}", n.inst),
            Self::Double(n) => format!("{:?}", n.inst),
            Self::Triple(n) => format!("{:?}", n.inst),
            Self::Quad(n) => format!("{:?}", n.inst),
            Self::Quint(n) => format!("{:?}", n.inst),
        };
        self.for_each_child(|n| {
            let _ = write!(out, " {}", n.print());
        });
        out
    }
}

#[derive(Default)]
struct Writer {
    bytes: Vec<u8>,
    blocks: Vec<Bytecode>,
}

impl IRNodeArray {
    pub fn serialize(&self) -> VmrtRes<Vec<u8>> {
        let mut w = Writer::default();
        w.array(self)?;
        Ok(w.bytes)
    }

    /// A function body is a raw sequence. Its implicit root cannot be targeted.
    pub fn serialize_body(&self) -> VmrtRes<Vec<u8>> {
        let mut w = Writer::default();
        w.sequence(self, IRBLOCK)?;
        Ok(w.bytes)
    }
}

impl VmIR {
    pub fn serialize(&self) -> VmrtRes<Vec<u8>> {
        let mut w = Writer::default();
        w.node(self, Position::Statement)?;
        Ok(w.bytes)
    }
}

impl Writer {
    fn sequence(&mut self, array: &IRNodeArray, inst: Bytecode) -> VmrtErr {
        // A stripped placeholder after a LEAVE must not conceal a list or
        // result block's final encoded operand.
        let mut items = array
            .iter()
            .filter(|n| !n.is_serialization_elided())
            .peekable();
        while let Some(node) = items.next() {
            self.node(node, Position::in_sequence(inst, items.peek().is_none()))?;
        }
        Ok(())
    }

    fn array(&mut self, array: &IRNodeArray) -> VmrtErr {
        let count = array
            .subs
            .iter()
            .filter(|s| !s.is_serialization_elided())
            .count();
        let Ok(count) = u16::try_from(count) else {
            return itr_err_fmt!(
                CompileError,
                "IRNodeArray length overflow: {} children serialize to {} stripped",
                array.subs.len(),
                count
            );
        };
        if !matches!(array.inst, IRBLOCK | IRBLOCKR | IRLIST) {
            return itr_err_fmt!(InstInvalid, "IRNodeArray: invalid opcode {:?}", array.inst);
        }
        self.bytes.push(array.inst as u8);
        self.bytes.extend(count.to_be_bytes());
        if array.inst != IRLIST {
            self.blocks.push(array.inst);
        }
        self.sequence(array, array.inst)?;
        if array.inst != IRLIST {
            self.blocks.pop();
        }
        Ok(())
    }

    fn node(&mut self, node: &VmIR, position: Position) -> VmrtErr {
        match node {
            IR::Array(array) => return self.array(array),
            IR::Empty(_) => return Ok(()),
            IR::TopStackValue(_) => {
                return itr_err_fmt!(
                    CompileError,
                    "IRNodeTopStackValue is codegen-only and cannot be serialized"
                )
            }
            IR::Ext(x) => match *x {},
            IR::Leave { depth, value } => {
                position.check_leave()?;
                let target = leave_target(&self.blocks, *depth)?;
                if (target == IRBLOCKR) != value.is_some()
                    || value.as_ref().is_some_and(|n| !n.hasretval())
                {
                    return itr_err_fmt!(InstInvalid, "IRLEAVE value must match target block");
                }
                self.bytes.extend([IRLEAVE as u8, *depth]);
                if let Some(n) = value {
                    self.node(n, Position::Operand)?;
                }
                return Ok(());
            }
            IR::Bytecodes(n) => {
                let Ok(len) = u16::try_from(n.codes.len()) else {
                    return itr_err_fmt!(
                        CompileError,
                        "IRNodeBytecodes payload too long ({} bytes)",
                        n.codes.len()
                    );
                };
                verify_ir_bytecode_stream_fragment(&n.codes)?;
                self.bytes.push(IRBYTECODE as u8);
                self.bytes.extend(len.to_be_bytes());
                self.bytes.extend_from_slice(&n.codes);
                return Ok(());
            }
            _ => {}
        }
        if node.bytecode() == IRLEAVE as u8 {
            return itr_err_fmt!(InstInvalid, "IRLEAVE must use the structured exit form");
        }
        self.bytes.push(node.bytecode());
        match node {
            IR::Param1(n) => self.bytes.push(n.para),
            IR::Param1Single(n) => self.bytes.push(n.para),
            IR::Param1Double(_) | IR::Param1Triple(_) | IR::Param1Quad(_) => {
                let parts = param1_multi_parts(node).expect("matched a multi-operand instruction");
                validate_param1_multi_node(parts.inst, parts.para, node.hasretval(), &parts.args)?;
                self.bytes.push(parts.para);
            }
            IR::Param2(n) => self.bytes.extend(n.para),
            IR::Param2Single(n) => self.bytes.extend(n.para),
            IR::Params(n) => self.bytes.extend_from_slice(&n.para),
            IR::ParamsSingle(n) => self.bytes.extend_from_slice(&n.para),
            _ => {}
        }
        let mut result = Ok(());
        let mut index = 0;
        node.for_each_child(|child| {
            if result.is_ok() {
                let role = match node {
                    IR::Double(n) => Position::in_instruction(n.inst, index),
                    IR::Triple(n) => Position::in_instruction(n.inst, index),
                    IR::Param1Single(n) => Position::in_instruction(n.inst, index),
                    _ => Position::Operand,
                };
                result = self.node(child, role);
                index += 1;
            }
        });
        result
    }
}

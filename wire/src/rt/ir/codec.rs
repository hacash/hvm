//! Prefix encoding for closed trees and a diagnostic tree printer shared with
//! frontends. The arity of IRLEAVE is determined by the referenced block.
use super::build::check_for_emission;
use super::parse::{validate_irlist_stack_tail, validate_stack_access};
use super::position::{leave_target, Context};
use super::{
    param1_multi_parts, validate_param1_multi_node, verify_ir_bytecode_stream_fragment,
    IRExtension, IRNodeArray, IRView, VmIR, IR,
};
use crate::itr_err_fmt;
use crate::rt::bytecode::IrForm;
use crate::rt::Bytecode::*;
use crate::rt::ItrErrCode::{CodeTooLong, CompileError, InstInvalid};
use crate::rt::{Bytecode, VmrtErr, VmrtRes};
use std::fmt::Write;

impl<X: IRExtension> IR<X> {
    pub fn print(&self) -> String {
        let mut out = match self.view() {
            IRView::Array(n) => return n.print(),
            IRView::Leaf(n) => return n.print(),
            IRView::Param1(n) => return n.print(),
            IRView::Param2(n) => return n.print(),
            IRView::Params(n) => return n.print(),
            IRView::Bytecodes(n) => return n.print(),
            IRView::Ext(x) => return x.print(),
            IRView::Leave { depth, .. } => format!("IRLEAVE {depth}"),
            IRView::Param1Single(n) => format!("{:?} {}", n.inst, n.para),
            IRView::Param1Double(n) => format!("{:?} {}", n.inst, n.para),
            IRView::Param1Triple(n) => format!("{:?} {}", n.inst, n.para),
            IRView::Param1Quad(n) => format!("{:?} {}", n.inst, n.para),
            IRView::Param2Single(n) => {
                format!("{:?} 0x{}", n.inst, sys::ToHex::to_hex(&n.para[..]))
            }
            IRView::ParamsSingle(n) => {
                format!("{:?} 0x{}", n.inst, sys::ToHex::to_hex(n.para.as_slice()))
            }
            IRView::Single(n) => format!("{:?}", n.inst),
            IRView::Double(n) => format!("{:?}", n.inst),
            IRView::Triple(n) => format!("{:?}", n.inst),
            IRView::Quad(n) => format!("{:?}", n.inst),
            IRView::Quint(n) => format!("{:?}", n.inst),
        };
        self.for_each_child(|n| {
            let _ = write!(out, " {}", n.print());
        });
        out
    }
}

/// Prefix encoding and pre-emission checks walk the same parent contexts.
/// With no output buffer, validate static instruction restrictions as well.
struct Writer<'a> {
    bytes: Option<&'a mut Vec<u8>>,
    remaining: usize,
    blocks: Vec<Bytecode>,
}

impl IRNodeArray {
    pub fn serialize(&self) -> VmrtRes<Vec<u8>> {
        let mut bytes = Vec::new();
        Writer::new(Some(&mut bytes)).array(self, Context::ROOT)?;
        Ok(bytes)
    }

    /// A function body is a raw sequence. Its implicit root cannot be targeted.
    pub fn serialize_body(&self) -> VmrtRes<Vec<u8>> {
        let mut bytes = Vec::new();
        Writer::new(Some(&mut bytes)).body(self)?;
        Ok(bytes)
    }

    /// Check an implicit function root before emission, without materializing
    /// IRCode. Path, layout and host-specific checks require later stages.
    pub fn validate_body(&self) -> VmrtErr {
        Writer::new(None).body(self)
    }
}

impl VmIR {
    pub fn serialize(&self) -> VmrtRes<Vec<u8>> {
        let mut bytes = Vec::new();
        Writer::new(Some(&mut bytes)).node(self, Context::ROOT)?;
        Ok(bytes)
    }

    /// Check a single node for emission. A top-level block here is explicit.
    pub fn validate_node(&self) -> VmrtErr {
        Writer::new(None).node(self, Context::ROOT)
    }
}

impl<'a> Writer<'a> {
    fn new(bytes: Option<&'a mut Vec<u8>>) -> Self {
        Self {
            bytes,
            remaining: usize::MAX,
            blocks: Vec::new(),
        }
    }

    fn put(&mut self, data: &[u8]) -> VmrtErr {
        let Some(remaining) = self.remaining.checked_sub(data.len()) else {
            // Stop at the first overflowing write. The unvisited suffix can
            // make the full body larger, so only report a lower bound here.
            let limit = usize::from(u16::MAX);
            let needed = limit + (data.len() - self.remaining);
            return itr_err_fmt!(
                CodeTooLong,
                "serialized IR block needs at least {needed} bytes, over the \
                 {limit}-byte (u16) code segment ceiling — split the function into smaller functions"
            );
        };
        self.remaining = remaining;
        if let Some(bytes) = &mut self.bytes {
            bytes.extend_from_slice(data);
        }
        Ok(())
    }

    fn body(&mut self, array: &IRNodeArray) -> VmrtErr {
        if array.inst != IRBLOCK {
            return itr_err_fmt!(InstInvalid, "expected an implicit IRBLOCK function body");
        }
        self.remaining = usize::from(u16::MAX);
        for child in &array.subs {
            self.node(child, Context::ROOT)?;
        }
        Ok(())
    }

    fn array(&mut self, array: &IRNodeArray, ctx: Context) -> VmrtErr {
        let count = array.subs.len();
        let Ok(count) = u16::try_from(count) else {
            return itr_err_fmt!(
                CompileError,
                "IRNodeArray length overflow: {} children",
                count
            );
        };
        if !matches!(array.inst, IRBLOCK | IRBLOCKR | IRLIST | IRLISTR) {
            return itr_err_fmt!(InstInvalid, "IRNodeArray: invalid opcode {:?}", array.inst);
        }
        if array.inst.return_value() && count == 0 {
            return itr_err_fmt!(InstInvalid, "empty {:?} expression", array.inst);
        }
        self.put(&[array.inst as u8])?;
        self.put(&count.to_be_bytes())?;
        let list = matches!(array.inst, IRLIST | IRLISTR);
        if !list {
            self.blocks.push(array.inst);
        }
        for (i, node) in array.iter().enumerate() {
            self.node(node, ctx.in_sequence(array.inst, i + 1 == array.len()))?;
        }
        if list {
            validate_irlist_stack_tail(&array.subs)?;
        } else {
            self.blocks.pop();
        }
        Ok(())
    }

    fn fragment(&mut self, codes: &[u8]) -> VmrtErr {
        let Ok(len) = u16::try_from(codes.len()) else {
            return itr_err_fmt!(
                CompileError,
                "IRNodeBytecodes payload too long ({} bytes)",
                codes.len()
            );
        };
        verify_ir_bytecode_stream_fragment(codes)?;
        self.put(&[IRBYTECODE as u8])?;
        self.put(&len.to_be_bytes())?;
        self.put(codes)
    }

    fn node(&mut self, node: &VmIR, ctx: Context) -> VmrtErr {
        ctx.check_depth()?;
        let inst = node.opcode().expect("closed VmIR node");
        ctx.check_loop(inst)?;
        ctx.position.check_result(node)?;
        // Raw-only nodes encode as fragments, never as standalone prefixes.
        if inst.ir_form() != IrForm::RawOnly {
            validate_stack_access(inst, inst.metadata(), ctx.position)?;
        }
        match node.view() {
            IRView::Array(array) => return self.array(array, ctx),
            IRView::Ext(x) => match *x {},
            IRView::Leave { depth, value } => {
                ctx.position.check_leave()?;
                let target = leave_target(&self.blocks, *depth)?;
                if (target == IRBLOCKR) != value.is_some() {
                    return itr_err_fmt!(InstInvalid, "IRLEAVE value must match target block");
                }
                self.put(&[IRLEAVE as u8, *depth])?;
                if let Some(n) = value {
                    self.node(n, ctx.in_instruction(inst, 0))?;
                }
                return Ok(());
            }
            IRView::Bytecodes(n) => return self.fragment(&n.codes),
            // Raw-only operations have no standalone prefix encoding.
            IRView::Leaf(n) if n.inst.ir_form() == IrForm::RawOnly => {
                return self.fragment(&[n.inst as u8]);
            }
            IRView::Param1(n) if n.inst.ir_form() == IrForm::RawOnly => {
                return self.fragment(&[n.inst as u8, n.para]);
            }
            _ => {}
        }
        if let Some(parts) = param1_multi_parts(node) {
            validate_param1_multi_node(parts.inst, parts.para, &parts.args)?;
        }
        if self.bytes.is_none() {
            check_for_emission(inst, node.operands())?;
        }
        self.put(&[inst as u8])?;
        self.put(node.operands())?;
        let mut result = Ok(());
        let mut index = 0;
        node.for_each_child(|child| {
            if result.is_ok() {
                result = self.node(child, ctx.in_instruction(inst, index));
                index += 1;
            }
        });
        result
    }
}

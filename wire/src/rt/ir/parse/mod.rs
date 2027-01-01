//! Decode a serialized IR tree, tracking nesting, stack context and loop depth.

mod stack_rules;
pub use stack_rules::validate_irlist_stack_tail;
pub(super) use stack_rules::validate_stack_access;

use super::build::check_for_emission;
use super::parameterized::validate_param1_multi_arity;
use super::position::{leave_target, Context, Position};
use super::{
    IRNodeArray, IRNodeBytecodes, IRNodeDouble, IRNodeLeaf, IRNodeParam1, IRNodeParam1Double,
    IRNodeParam1Quad, IRNodeParam1Single, IRNodeParam1Triple, IRNodeParam2, IRNodeParam2Single,
    IRNodeParams, IRNodeParamsSingle, IRNodeQuad, IRNodeQuint, IRNodeSingle, IRNodeTriple, VmIR,
    IR,
};
use crate::rt::Bytecode::*;
use crate::rt::ItrErrCode::*;
use crate::rt::{Bytecode, BytecodeMetadata, VmrtRes};
use crate::{itr_err_code, itr_err_fmt};

/// Parse a raw sequence of instructions as a list (no IRLIST header).
pub fn parse_ir_list(stuff: &[u8], seek: &mut usize) -> VmrtRes<IRNodeArray> {
    IrReader::new(stuff, seek).sequence(IRNodeArray::new_list(), "stream")
}

/// Parse a raw sequence as a statement block (no IRBLOCK header).
pub fn parse_ir_block(stuff: &[u8], seek: &mut usize) -> VmrtRes<IRNodeArray> {
    IrReader::new(stuff, seek).sequence(IRNodeArray::new_block(), "block")
}

/// Read a complete implicit function root for emission, including the static
/// opcode and immediate checks performed by `IRNodeArray::validate_body`.
/// Layout, path and chain-specific validation still follow emission.
pub fn parse_ir_body(stuff: &[u8]) -> VmrtRes<IRNodeArray> {
    let mut seek = 0;
    let mut reader = IrReader::new(stuff, &mut seek);
    reader.for_emission = true;
    reader.sequence(IRNodeArray::new_block(), "block")
}

/// Parse one required node, advancing the caller's cursor as bytes are consumed.
pub fn parse_ir_node_one(stuff: &[u8], seek: &mut usize) -> VmrtRes<Box<VmIR>> {
    IrReader::new(stuff, seek).node(Context::ROOT)
}

/// Keep the caller's offset live, including when decoding stops on an error.
struct IrReader<'input, 'cursor> {
    stuff: &'input [u8],
    seek: &'cursor mut usize,
    blocks: Vec<Bytecode>,
    for_emission: bool,
}

impl<'input, 'cursor> IrReader<'input, 'cursor> {
    fn new(stuff: &'input [u8], seek: &'cursor mut usize) -> Self {
        Self {
            stuff,
            seek,
            blocks: Vec::new(),
            for_emission: false,
        }
    }

    fn sequence(&mut self, mut nodes: IRNodeArray, kind: &str) -> VmrtRes<IRNodeArray> {
        let codelen = self.stuff.len();
        let u16max = u16::MAX as usize;
        if codelen > u16max {
            return itr_err_fmt!(
                CodeTooLong,
                "serialized IR {kind} is {codelen} bytes, over the \
                 {u16max}-byte (u16) parse window — the function body is too large"
            );
        }
        while *self.seek < codelen {
            nodes.push(self.node(Context::ROOT)?);
        }
        Ok(nodes)
    }

    fn take(&mut self, len: usize) -> VmrtRes<&[u8]> {
        let start = *self.seek;
        let Some(end) = start.checked_add(len) else {
            return itr_err_code!(CodeOverflow);
        };
        if end > self.stuff.len() {
            return itr_err_code!(CodeOverflow);
        }
        *self.seek = end;
        Ok(&self.stuff[start..end])
    }

    fn byte(&mut self) -> VmrtRes<u8> {
        Ok(self.take(1)?[0])
    }

    fn pair(&mut self) -> VmrtRes<[u8; 2]> {
        let bytes = self.take(2)?;
        Ok([bytes[0], bytes[1]])
    }

    fn node(&mut self, ctx: Context) -> VmrtRes<Box<VmIR>> {
        ctx.check_depth()?;

        // An unknown opcode or a misplaced loop control leaves the cursor
        // on the instruction. Check both before reading its parameters.
        let Some(&byte) = self.stuff.get(*self.seek) else {
            return itr_err_code!(CodeOverflow);
        };
        let inst = Bytecode::try_from_u8(byte)?;
        ctx.check_loop(inst)?;
        *self.seek += 1;

        let meta = inst.metadata();
        validate_stack_access(inst, meta, ctx.position)?;
        let node: Box<VmIR> = match inst {
            IRLEAVE => {
                ctx.position.check_leave()?;
                let depth = self.byte()?;
                let target = leave_target(&self.blocks, depth)?;
                let value = if target == IRBLOCKR {
                    Some(self.node(ctx.in_instruction(inst, 0))?)
                } else {
                    None
                };
                IR::IRLEAVE { depth, value }.boxed()
            }
            IRBYTECODE => {
                let len = u16::from_be_bytes(self.pair()?) as usize;
                // In-process builders and serialized fragments share this verifier.
                IRNodeBytecodes::new(self.take(len)?.to_vec())?.boxed()
            }
            IRLIST | IRLISTR | IRBLOCK | IRBLOCKR => self.container(inst, ctx)?.try_boxed()?,
            PBUF | PBUFL => self.buffer(inst)?.try_boxed()?,
            _ => self.instruction(inst, meta, ctx)?,
        };

        ctx.position.check_result(&node)?;
        if self.for_emission {
            check_for_emission(inst, node.operands())?;
        }
        Ok(node)
    }

    fn container(&mut self, inst: Bytecode, ctx: Context) -> VmrtRes<IRNodeArray> {
        let mut nodes = IRNodeArray::with_opcode(inst);
        let count = u16::from_be_bytes(self.pair()?);
        if inst.return_value() && count == 0 {
            return itr_err_fmt!(InstInvalid, "empty {:?} expression", inst);
        }
        // The raw body root, lists, conditionals and loops never count as blocks.
        if !matches!(inst, IRLIST | IRLISTR) {
            self.blocks.push(inst);
        }
        for i in 0..count {
            nodes.push(self.node(ctx.in_sequence(inst, i + 1 == count))?);
        }
        if matches!(inst, IRLIST | IRLISTR) {
            validate_irlist_stack_tail(&nodes.subs)?;
        } else {
            self.blocks.pop();
        }
        Ok(nodes)
    }

    /// The serialized parameter includes its original one- or two-byte length.
    fn buffer(&mut self, inst: Bytecode) -> VmrtRes<IRNodeParams> {
        let (len, mut para) = if inst == PBUF {
            let byte = self.byte()?;
            (byte as usize, vec![byte])
        } else {
            let pair = self.pair()?;
            (u16::from_be_bytes(pair) as usize, pair.to_vec())
        };
        para.extend_from_slice(self.take(len)?);
        Ok(IRNodeParams { inst, para })
    }

    /// Validate the FIN selector before consuming any of the operands.
    fn checked_parameter(&mut self, inst: Bytecode, count: usize) -> VmrtRes<u8> {
        let para = self.byte()?;
        validate_param1_multi_arity(inst, para, count)?;
        Ok(para)
    }

    /// The opcode metadata determines the parameter width and operand count.
    fn instruction(
        &mut self,
        inst: Bytecode,
        meta: BytecodeMetadata,
        ctx: Context,
    ) -> VmrtRes<Box<VmIR>> {
        if !meta.valid {
            return itr_err_fmt!(InstInvalid, "bytecode {} not found", inst as u8);
        }
        let operand = |reader: &mut Self, index| reader.node(ctx.in_instruction(inst, index));
        let node: Box<VmIR> = match (meta.param, meta.input) {
            (0, 0 | 255) => IRNodeLeaf::notext(inst).try_boxed()?,
            (0, 1) => IRNodeSingle {
                inst,
                subx: operand(self, 0)?,
            }
            .try_boxed()?,
            (0, 2) => IRNodeDouble {
                inst,
                subx: operand(self, 0)?,
                suby: operand(self, 1)?,
            }
            .try_boxed()?,
            (0, 3) => IRNodeTriple {
                inst,
                subx: operand(self, 0)?,
                suby: operand(self, 1)?,
                subz: operand(self, 2)?,
            }
            .try_boxed()?,
            (0, 4) => IRNodeQuad {
                inst,
                subx: operand(self, 0)?,
                suby: operand(self, 1)?,
                subz: operand(self, 2)?,
                subw: operand(self, 3)?,
            }
            .try_boxed()?,
            (0, 5) => IRNodeQuint {
                inst,
                suba: operand(self, 0)?,
                subb: operand(self, 1)?,
                subc: operand(self, 2)?,
                subd: operand(self, 3)?,
                sube: operand(self, 4)?,
            }
            .try_boxed()?,
            (1, 0 | 255) => IRNodeParam1 {
                inst,
                para: self.byte()?,
                text: String::new(),
            }
            .try_boxed()?,
            (1, 1) => IRNodeParam1Single {
                inst,
                para: self.byte()?,
                subx: operand(self, 0)?,
            }
            .try_boxed()?,
            (1, 2) => IRNodeParam1Double {
                inst,
                para: self.checked_parameter(inst, 2)?,
                subx: operand(self, 0)?,
                suby: operand(self, 1)?,
            }
            .try_boxed()?,
            (1, 3) => IRNodeParam1Triple {
                inst,
                para: self.checked_parameter(inst, 3)?,
                subx: operand(self, 0)?,
                suby: operand(self, 1)?,
                subz: operand(self, 2)?,
            }
            .try_boxed()?,
            (1, 4) => IRNodeParam1Quad {
                inst,
                para: self.checked_parameter(inst, 4)?,
                subx: operand(self, 0)?,
                suby: operand(self, 1)?,
                subz: operand(self, 2)?,
                subw: operand(self, 3)?,
            }
            .try_boxed()?,
            (2, 0 | 255) => IRNodeParam2 {
                inst,
                para: self.pair()?,
            }
            .try_boxed()?,
            (2, 1) => IRNodeParam2Single {
                inst,
                para: self.pair()?,
                subx: operand(self, 0)?,
            }
            .try_boxed()?,
            (width, 0) => IRNodeParams {
                inst,
                para: self.take(width as usize)?.to_vec(),
            }
            .try_boxed()?,
            (width, 1) => IRNodeParamsSingle {
                inst,
                para: self.take(width as usize)?.to_vec(),
                subx: operand(self, 0)?,
            }
            .try_boxed()?,
            _ => {
                return itr_err_fmt!(
                    InstInvalid,
                    "invalid irnode {:?} of ps={} i={}",
                    inst,
                    meta.param,
                    meta.input
                )
            }
        };
        Ok(node)
    }
}

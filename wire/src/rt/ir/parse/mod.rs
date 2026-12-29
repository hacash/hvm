//! Decode a serialized IR tree, tracking nesting, stack context and loop depth.

mod stack_rules;
pub use stack_rules::validate_irlist_stack_tail;
use stack_rules::validate_stack_access;

use super::parameterized::validate_param1_multi_arity;
use super::position::{leave_target, Position};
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
    IrReader {
        stuff,
        seek,
        blocks: Vec::new(),
    }
    .sequence(IRNodeArray::new_list(), "stream")
}

/// Parse a raw sequence as a statement block (no IRBLOCK header).
pub fn parse_ir_block(stuff: &[u8], seek: &mut usize) -> VmrtRes<IRNodeArray> {
    IrReader {
        stuff,
        seek,
        blocks: Vec::new(),
    }
    .sequence(IRNodeArray::new_block(), "block")
}

/// Parse one required node, advancing the caller's cursor as bytes are consumed.
pub fn parse_ir_node_one(stuff: &[u8], seek: &mut usize) -> VmrtRes<Box<VmIR>> {
    IrReader {
        stuff,
        seek,
        blocks: Vec::new(),
    }
    .node(0, 0, Position::Statement)
}

/// Keep the caller's offset live, including when decoding stops on an error.
struct IrReader<'input, 'cursor> {
    stuff: &'input [u8],
    seek: &'cursor mut usize,
    blocks: Vec<Bytecode>,
}

impl IrReader<'_, '_> {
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
            nodes.push(self.node(0, 0, Position::Statement)?);
        }
        Ok(nodes)
    }

    fn take(&mut self, len: usize) -> VmrtRes<&[u8]> {
        let start = *self.seek;
        let end = start + len;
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

    fn node(&mut self, depth: usize, loop_depth: usize, position: Position) -> VmrtRes<Box<VmIR>> {
        if depth > 32 {
            return itr_err_code!(IRNodeOverDepth);
        }

        // An unknown opcode or a misplaced loop control leaves the cursor
        // on the instruction. Check both before reading its parameters.
        let Some(&byte) = self.stuff.get(*self.seek) else {
            return itr_err_code!(CodeOverflow);
        };
        let inst = Bytecode::try_from_u8(byte)?;
        if matches!(inst, IRBREAK | IRCONTINUE) && loop_depth == 0 {
            return itr_err_fmt!(
                InstInvalid,
                "{:?} is only valid inside a while loop body",
                inst
            );
        }
        *self.seek += 1;

        let meta = inst.metadata();
        validate_stack_access(inst, meta, position)?;
        let hrtv = meta.output == 1;
        let child_depth = depth + 1;
        let node: Box<VmIR> = match inst {
            IRLEAVE => {
                position.check_leave()?;
                let depth = self.byte()?;
                let target = leave_target(&self.blocks, depth)?;
                let value = if target == IRBLOCKR {
                    Some(self.node(child_depth, loop_depth, Position::Operand)?)
                } else {
                    None
                };
                IR::Leave { depth, value }.boxed()
            }
            IRBYTECODE => {
                let len = u16::from_be_bytes(self.pair()?) as usize;
                // In-process builders and serialized fragments share this verifier.
                IR::boxed_from(IRNodeBytecodes::new(self.take(len)?.to_vec())?)
            }
            IRLIST | IRBLOCK | IRBLOCKR => {
                IR::boxed_from(self.container(inst, child_depth, loop_depth)?)
            }
            IRIF | IRIFR => {
                let branch = Position::in_instruction(inst, 1);
                IR::boxed_from(IRNodeTriple {
                    hrtv,
                    inst,
                    subx: self.node(child_depth, loop_depth, Position::Operand)?,
                    suby: self.node(child_depth, loop_depth, branch)?,
                    subz: self.node(child_depth, loop_depth, branch)?,
                })
            }
            // The condition inherits the surrounding loop scope. Only the body
            // opens a new one in which IRBREAK and IRCONTINUE become legal.
            IRWHILE => IR::boxed_from(IRNodeDouble {
                hrtv,
                inst,
                subx: self.node(child_depth, loop_depth, Position::Operand)?,
                suby: self.node(
                    child_depth,
                    loop_depth + 1,
                    Position::in_instruction(inst, 1),
                )?,
            }),
            PBUF | PBUFL => IR::boxed_from(self.buffer(inst, hrtv)?),
            _ => self.instruction(inst, meta, child_depth, loop_depth)?,
        };

        // A list or block can acquire its return value from its final child.
        if position.requires_result() && !node.hasretval() {
            return itr_err_fmt!(
                InstInvalid,
                "irnode {} return value check failed",
                inst as u8
            );
        }
        Ok(node)
    }

    fn container(
        &mut self,
        inst: Bytecode,
        depth: usize,
        loop_depth: usize,
    ) -> VmrtRes<IRNodeArray> {
        let mut nodes = IRNodeArray::with_opcode(inst);
        let count = u16::from_be_bytes(self.pair()?);
        if inst == IRBLOCKR && count == 0 {
            return itr_err_fmt!(InstInvalid, "empty block expr");
        }
        // The raw body root, IRLIST, conditionals and loops never count as blocks.
        if inst != IRLIST {
            self.blocks.push(inst);
        }
        for i in 0..count {
            let role = Position::in_sequence(inst, i + 1 == count);
            nodes.push(self.node(depth, loop_depth, role)?);
        }
        if inst == IRLIST {
            validate_irlist_stack_tail(&nodes.subs)?;
        } else {
            self.blocks.pop();
        }
        Ok(nodes)
    }

    /// The serialized parameter includes its original one- or two-byte length.
    fn buffer(&mut self, inst: Bytecode, hrtv: bool) -> VmrtRes<IRNodeParams> {
        let (len, mut para) = if inst == PBUF {
            let byte = self.byte()?;
            (byte as usize, vec![byte])
        } else {
            let pair = self.pair()?;
            (u16::from_be_bytes(pair) as usize, pair.to_vec())
        };
        para.extend_from_slice(self.take(len)?);
        Ok(IRNodeParams { hrtv, inst, para })
    }

    /// Validate the FIN selector before consuming any of the operands.
    fn checked_parameter(&mut self, inst: Bytecode, hrtv: bool, count: usize) -> VmrtRes<u8> {
        let para = self.byte()?;
        validate_param1_multi_arity(inst, para, hrtv, count)?;
        Ok(para)
    }

    /// The opcode metadata determines the parameter width and operand count.
    fn instruction(
        &mut self,
        inst: Bytecode,
        meta: BytecodeMetadata,
        depth: usize,
        loop_depth: usize,
    ) -> VmrtRes<Box<VmIR>> {
        if !meta.valid {
            return itr_err_fmt!(InstInvalid, "bytecode {} not found", inst as u8);
        }
        let hrtv = meta.output == 1;
        let operand = |reader: &mut Self| reader.node(depth, loop_depth, Position::Operand);
        let node: Box<VmIR> = match (meta.param, meta.input) {
            (0, 0 | 255) => IR::boxed_from(IRNodeLeaf::notext(hrtv, inst)),
            (0, 1) => IR::boxed_from(IRNodeSingle {
                hrtv,
                inst,
                subx: operand(self)?,
            }),
            (0, 2) => {
                let first = Position::in_instruction(inst, 0);
                IR::boxed_from(IRNodeDouble {
                    hrtv,
                    inst,
                    subx: self.node(depth, loop_depth, first)?,
                    suby: operand(self)?,
                })
            }
            (0, 3) => IR::boxed_from(IRNodeTriple {
                hrtv,
                inst,
                subx: operand(self)?,
                suby: operand(self)?,
                subz: operand(self)?,
            }),
            (0, 4) => IR::boxed_from(IRNodeQuad {
                hrtv,
                inst,
                subx: operand(self)?,
                suby: operand(self)?,
                subz: operand(self)?,
                subw: operand(self)?,
            }),
            (0, 5) => IR::boxed_from(IRNodeQuint {
                hrtv,
                inst,
                suba: operand(self)?,
                subb: operand(self)?,
                subc: operand(self)?,
                subd: operand(self)?,
                sube: operand(self)?,
            }),
            (1, 0 | 255) => IR::boxed_from(IRNodeParam1 {
                hrtv,
                inst,
                para: self.byte()?,
                text: String::new(),
            }),
            (1, 1) => {
                let role = Position::in_instruction(inst, 0);
                IR::boxed_from(IRNodeParam1Single {
                    hrtv,
                    inst,
                    para: self.byte()?,
                    subx: self.node(depth, loop_depth, role)?,
                })
            }
            (1, 2) => IR::boxed_from(IRNodeParam1Double {
                hrtv,
                inst,
                para: self.checked_parameter(inst, hrtv, 2)?,
                subx: operand(self)?,
                suby: operand(self)?,
            }),
            (1, 3) => IR::boxed_from(IRNodeParam1Triple {
                hrtv,
                inst,
                para: self.checked_parameter(inst, hrtv, 3)?,
                subx: operand(self)?,
                suby: operand(self)?,
                subz: operand(self)?,
            }),
            (1, 4) => IR::boxed_from(IRNodeParam1Quad {
                hrtv,
                inst,
                para: self.checked_parameter(inst, hrtv, 4)?,
                subx: operand(self)?,
                suby: operand(self)?,
                subz: operand(self)?,
                subw: operand(self)?,
            }),
            (2, 0 | 255) => IR::boxed_from(IRNodeParam2 {
                hrtv,
                inst,
                para: self.pair()?,
            }),
            (2, 1) => IR::boxed_from(IRNodeParam2Single {
                hrtv,
                inst,
                para: self.pair()?,
                subx: operand(self)?,
            }),
            (width, 0) => IR::boxed_from(IRNodeParams {
                hrtv,
                inst,
                para: self.take(width as usize)?.to_vec(),
            }),
            (width, 1) => IR::boxed_from(IRNodeParamsSingle {
                hrtv,
                inst,
                para: self.take(width as usize)?.to_vec(),
                subx: operand(self)?,
            }),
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

//! Postfix emission into one function buffer. Labels store absolute operand
//! positions, so nesting a loop inside a conditional never rebases a patch,
//! a diagnostic range or a constant reference.

use crate::exits::ExitChecks;
use std::ops::Range;
use vmwire::itr_err_fmt;
use vmwire::rt::ir::{
    validate_irlist_stack_tail, validate_param1_multi_node, verify_ir_bytecode_stream_fragment,
    IRNodeArray, IRNodeTriple, VmIR,
};
use vmwire::rt::Bytecode::*;
use vmwire::rt::ItrErrCode::*;
use vmwire::rt::{Bytecode, VmrtErr, VmrtRes};

const JUMP_LEN: usize = 3;
const MAX_BRANCH: usize = i16::MAX as usize - JUMP_LEN - 64;

#[derive(Default)]
struct Label(Vec<usize>);

impl Label {
    /// The displacement is relative to the instruction following the jump.
    fn resolve(self, code: &mut [u8], target: usize, name: &str) -> VmrtErr {
        for slot in self.0 {
            let offset = target as i64 - (slot + 2) as i64;
            let Ok(delta) = i16::try_from(offset) else {
                return itr_err_fmt!(CompileError, "{} jump out of i16 range: {}", name, offset);
            };
            code[slot..slot + 2].copy_from_slice(&delta.to_be_bytes());
        }
        Ok(())
    }
}

fn jump(code: &mut Vec<u8>, label: &mut Label, opcode: Bytecode) {
    code.push(opcode as u8);
    label.0.push(code.len());
    code.extend([0, 0]);
}

struct Block {
    start: usize,
    result: bool,
    end: Label,
}

#[derive(Default)]
struct Loop {
    head: Label,
    exit: Label,
}

#[derive(Default)]
struct Emitter {
    bytes: Vec<u8>,
    trace: Option<Vec<Range<usize>>>,
    blocks: Vec<Block>,
    loops: Vec<Loop>,
    checks: ExitChecks,
}

/// Only the body of a loop passes its break/continue labels to nested
/// statement groups. Operand evaluation starts its own control context.
#[derive(Clone, Copy)]
enum Position {
    Root,
    Statement { in_loop: bool },
    ListItem { in_loop: bool, result_slot: bool },
    Operand,
}

impl Position {
    fn in_loop(self) -> bool {
        matches!(
            self,
            Self::Statement { in_loop: true } | Self::ListItem { in_loop: true, .. }
        )
    }
}

pub(crate) fn generate(root: &VmIR, traced: bool) -> VmrtRes<(Vec<u8>, Vec<Range<usize>>)> {
    let mut emitter = Emitter {
        trace: traced.then(Vec::new),
        ..Emitter::default()
    };
    emitter.emit(root, Position::Root)?;
    emitter.checks.verify(&emitter.bytes)?;
    Ok((emitter.bytes, emitter.trace.unwrap_or_default()))
}

impl Emitter {
    /// True when the statement definitely cannot reach the next statement.
    /// A jump to the end of *this* block is a fall-through of that block.
    fn emit(&mut self, node: &VmIR, pos: Position) -> VmrtRes<bool> {
        // An empty instruction operand reads a value supplied by the caller.
        // A guard that consumes a duplicate uses an explicit list result.
        if matches!(pos, Position::Operand) && !node.hasretval() && !matches!(node, VmIR::Empty(_))
        {
            return itr_err_fmt!(InstInvalid, "operand must return a value");
        }
        let start = self.bytes.len();
        let id = self.trace.as_mut().map(|trace| {
            trace.push(start..start);
            trace.len() - 1
        });
        let exits = match node {
            VmIR::Array(group) => self.group(group, pos)?,
            VmIR::Triple(branch) if matches!(branch.inst, IRIF | IRIFR) => {
                if branch.hrtv != (branch.inst == IRIFR) {
                    return itr_err_fmt!(InstInvalid, "invalid IR conditional result");
                }
                self.branch(branch, pos)?
            }
            VmIR::Double(pair) if pair.inst == IRWHILE => {
                if pair.hrtv {
                    return itr_err_fmt!(InstInvalid, "IRWHILE cannot return a value");
                }
                self.while_loop(&pair.subx, &pair.suby)?;
                false
            }
            VmIR::Leaf(leaf) if matches!(leaf.inst, IRBREAK | IRCONTINUE) => {
                if leaf.hrtv {
                    return itr_err_fmt!(InstInvalid, "loop control cannot return a value");
                }
                if !pos.in_loop() {
                    return itr_err_fmt!(
                        CompileError,
                        "{:?} appeared outside a while-loop body",
                        leaf.inst
                    );
                }
                let scope = self
                    .loops
                    .last_mut()
                    .expect("loop statement has an active loop");
                let target = if leaf.inst == IRBREAK {
                    &mut scope.exit
                } else {
                    &mut scope.head
                };
                jump(&mut self.bytes, target, JMPSL);
                // Preserve the existing layout of branch skips adjacent to loop control.
                false
            }
            VmIR::Leave { depth, value } => {
                self.leave(*depth, value.as_deref(), pos)?;
                true
            }
            VmIR::Bytecodes(raw) => {
                verify_ir_bytecode_stream_fragment(&raw.codes)?;
                self.bytes.extend_from_slice(&raw.codes);
                false
            }
            VmIR::Empty(_) => false,
            VmIR::TopStackValue(_) => {
                if !matches!(
                    pos,
                    Position::ListItem {
                        result_slot: true,
                        ..
                    }
                ) {
                    return itr_err_fmt!(InstInvalid, "implicit stack result requires a preceding IRLIST expression and final position");
                }
                false
            }
            VmIR::Ext(x) => match *x {},
            _ => {
                let opcode = self.instruction(node, pos)?;
                matches!(opcode, RET | END | ERR | ABT | CODE_CALL)
            }
        };
        if let (Some(id), Some(trace)) = (id, &mut self.trace) {
            trace[id].end = self.bytes.len();
        }
        Ok(exits)
    }

    fn instruction(&mut self, node: &VmIR, pos: Position) -> VmrtRes<Bytecode> {
        let opcode = Bytecode::try_from_u8(node.bytecode())?;
        let meta = opcode.metadata();
        // A bytecode-mode IRLIST can spell a stack program directly, including
        // leaf operations that consume values pushed by earlier siblings.
        let flat = matches!(pos, Position::ListItem { .. });
        if opcode.is_ir_node()
            || !meta.valid
            || (!flat && (meta.output > 1 || node.hasretval() != (meta.output == 1)))
        {
            return itr_err_fmt!(InstInvalid, "invalid IR shape for {:?}", opcode);
        }
        let operands: &[u8] = match node {
            VmIR::Leaf(_)
            | VmIR::Single(_)
            | VmIR::Double(_)
            | VmIR::Triple(_)
            | VmIR::Quad(_)
            | VmIR::Quint(_) => &[],
            VmIR::Param1(n) => std::slice::from_ref(&n.para),
            VmIR::Param2(n) => &n.para,
            VmIR::Params(n) => &n.para,
            VmIR::Param1Single(n) => std::slice::from_ref(&n.para),
            VmIR::Param2Single(n) => &n.para,
            VmIR::ParamsSingle(n) => &n.para,
            VmIR::Param1Double(n) => {
                validate_param1_multi_node(n.inst, n.para, n.hrtv, &[&n.subx, &n.suby])?;
                std::slice::from_ref(&n.para)
            }
            VmIR::Param1Triple(n) => {
                validate_param1_multi_node(n.inst, n.para, n.hrtv, &[&n.subx, &n.suby, &n.subz])?;
                std::slice::from_ref(&n.para)
            }
            VmIR::Param1Quad(n) => {
                validate_param1_multi_node(
                    n.inst,
                    n.para,
                    n.hrtv,
                    &[&n.subx, &n.suby, &n.subz, &n.subw],
                )?;
                std::slice::from_ref(&n.para)
            }
            _ => return itr_err_fmt!(InstInvalid, "invalid instruction shape"),
        };
        let width = match opcode {
            PBUF if !operands.is_empty() => 1 + operands[0] as usize,
            PBUFL if operands.len() >= 2 => {
                2 + u16::from_be_bytes([operands[0], operands[1]]) as usize
            }
            _ => meta.param as usize,
        };
        if operands.len() != width {
            return itr_err_fmt!(InstParamsErr, "invalid immediate width for {:?}", opcode);
        }
        // Dynamic stack operations consume a list or previously pushed items.
        // They have no direct operand nodes in prefix IR.
        let expected = if meta.input == u8::MAX { 0 } else { meta.input };
        // Empty operand slots consume values already on the stack. Guard
        // expressions can nest several such operations in a single tree.
        let mut arity = 0;
        let mut state = Ok(());
        node.for_each_child(|child| {
            arity += 1;
            if state.is_ok() {
                state = self.emit(child, Position::Operand).map(|_| ());
            }
        });
        state?;
        if arity != expected && !(flat && arity == 0) {
            return itr_err_fmt!(InstInvalid, "invalid operand count for {:?}", opcode);
        }
        self.bytes.push(opcode as u8);
        self.bytes.extend_from_slice(operands);
        Ok(opcode)
    }

    fn group(&mut self, group: &IRNodeArray, pos: Position) -> VmrtRes<bool> {
        let list = group.inst == IRLIST;
        let result = group.inst == IRBLOCKR;
        let explicit = !list && !(group.inst == IRBLOCK && matches!(pos, Position::Root));
        match group.inst {
            IRLIST => validate_irlist_stack_tail(&group.subs)?,
            IRBLOCKR => match group.subs.last() {
                None => return itr_err_fmt!(CompileError, "block expression cannot be empty"),
                Some(tail) if !tail.hasretval() => {
                    return itr_err_fmt!(CompileError, "block expression must return a value")
                }
                _ => {}
            },
            IRBLOCK => {}
            _ => return itr_err_fmt!(CompileError, "IRNodeArray: invalid opcode {:?}", group.inst),
        }
        if explicit {
            self.blocks.push(Block {
                start: self.bytes.len(),
                result,
                end: Label::default(),
            });
        }
        let mut exits = false;
        for (i, child) in group.subs.iter().enumerate() {
            let tail = i + 1 == group.subs.len();
            // The result check above already excludes a direct exit at the
            // tail of IRBLOCKR. A nested array there still inherits its loop.
            let kind = if list {
                Position::ListItem {
                    in_loop: pos.in_loop(),
                    result_slot: i > 0 && tail,
                }
            } else {
                Position::Statement {
                    in_loop: pos.in_loop(),
                }
            };
            if list && tail && matches!(child.as_ref(), VmIR::Leave { .. }) {
                return itr_err_fmt!(InstInvalid, "IRLEAVE is not a list result");
            }
            exits = self.emit(child, kind)?;
            if !list && child.hasretval() && !(result && tail) {
                self.bytes.push(POP as u8);
            }
        }
        if explicit {
            let block = self.blocks.pop().expect("explicit block");
            if !block.end.0.is_empty() {
                let end = self.bytes.len();
                self.checks
                    .target(block.start..end, block.result, self.blocks.len());
                block.end.resolve(&mut self.bytes, end, "block exit")?;
                exits = false;
            }
        }
        Ok(exits)
    }

    fn leave(&mut self, depth: u8, value: Option<&VmIR>, pos: Position) -> VmrtErr {
        if !matches!(pos, Position::Statement { .. } | Position::ListItem { .. }) {
            return itr_err_fmt!(InstInvalid, "IRLEAVE requires a statement position");
        }
        let Some(id) = self.blocks.len().checked_sub(1 + depth as usize) else {
            return itr_err_fmt!(
                InstInvalid,
                "IRLEAVE target is outside the current function"
            );
        };
        if self.blocks[id].result != value.is_some() || value.is_some_and(|v| !v.hasretval()) {
            return itr_err_fmt!(InstInvalid, "IRLEAVE result does not match target block");
        }
        if let Some(value) = value {
            self.emit(value, Position::Operand)?;
        }
        self.checks.leave(self.bytes.len(), id);
        jump(&mut self.bytes, &mut self.blocks[id].end, JMPSL);
        if value.is_some() {
            // Retain the discarded-expression slot of a value-returning
            // statement. Its jump skips the POP, leaving the result intact.
            self.bytes.push(POP as u8);
        }
        Ok(())
    }

    fn branch(&mut self, node: &IRNodeTriple, pos: Position) -> VmrtRes<bool> {
        let expression = node.inst == IRIFR;
        if expression && (!node.suby.hasretval() || !node.subz.hasretval()) {
            return itr_err_fmt!(CompileError, "if expression branch must return a value");
        }
        let location = if expression {
            Position::Operand
        } else {
            Position::Statement {
                in_loop: pos.in_loop(),
            }
        };
        let start = self.bytes.len();
        self.emit(&node.subx, Position::Operand)?;
        let mut yes = Label::default();
        jump(&mut self.bytes, &mut yes, BRSL);
        let otherwise = self.bytes.len();
        let z = self.trace.as_ref().map_or(0, Vec::len);
        let else_exits = self.emit(&node.subz, location)?;
        if !expression && node.subz.hasretval() {
            self.bytes.push(POP as u8);
        }
        let mut done = Label::default();
        if !else_exits {
            jump(&mut self.bytes, &mut done, JMPSL);
        }
        let then = self.bytes.len();
        let y = self.trace.as_ref().map_or(0, Vec::len);
        let then_exits = self.emit(&node.suby, location)?;
        if !expression && node.suby.hasretval() {
            self.bytes.push(POP as u8);
        }
        let end = self.bytes.len();
        if then - otherwise > MAX_BRANCH
            || end - then > MAX_BRANCH
            || (!pos.in_loop() && end - start > u16::MAX as usize)
        {
            return itr_err_fmt!(CompileError, "compiled IR code is too long");
        }
        yes.resolve(&mut self.bytes, then, "then")?;
        done.resolve(&mut self.bytes, end, "else")?;
        if let Some(trace) = &mut self.trace {
            // Code runs condition, else, then. Restore preorder only in the
            // optional trace. No bounds or jump offsets need adjustment.
            trace[z..].rotate_left(y - z);
        }
        Ok(then_exits && else_exits)
    }

    fn while_loop(&mut self, cond: &VmIR, body: &VmIR) -> VmrtErr {
        let start = self.bytes.len();
        self.emit(cond, Position::Operand)?;
        let mut scope = Loop::default();
        jump(&mut self.bytes, &mut scope.exit, BRSLN);
        let body_start = self.bytes.len();
        self.loops.push(scope);
        self.emit(body, Position::Statement { in_loop: true })?;
        if body.hasretval() {
            self.bytes.push(POP as u8);
        }
        let mut scope = self.loops.pop().expect("loop opened above");
        jump(&mut self.bytes, &mut scope.head, JMPSL);
        let end = self.bytes.len();
        if end - body_start > MAX_BRANCH || end - start > MAX_BRANCH {
            return itr_err_fmt!(CompileError, "compiled IR code is too long");
        }
        scope.exit.resolve(&mut self.bytes, end, "break")?;
        scope.head.resolve(&mut self.bytes, start, "continue")
    }
}

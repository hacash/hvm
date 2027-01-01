//! Postfix emission into one function buffer. Labels store absolute operand
//! positions, so nesting a loop inside a conditional never rebases a patch,
//! a diagnostic range or a constant reference.

use crate::exits::{ExitChecks, Scope};
use std::ops::Range;
use vmwire::itr_err_fmt;
use vmwire::rt::bytecode::IrForm;
use vmwire::rt::ir::{IRNodeArray, IRNodeTriple, IRView, VmIR};
use vmwire::rt::verify::VerifyEntryStack;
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
    scope: Scope,
    result: bool,
    end: Label,
}

#[derive(Default)]
struct Loop {
    scope: Scope,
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
    Operand,
}

impl Position {
    fn in_loop(self) -> bool {
        matches!(self, Self::Statement { in_loop: true })
    }
}

pub(crate) fn generate(root: &VmIR, traced: bool) -> VmrtRes<(Vec<u8>, Vec<Range<usize>>)> {
    generate_for(root, traced, None)
}

pub(crate) fn generate_body(
    root: &VmIR,
    traced: bool,
    entry: VerifyEntryStack,
) -> VmrtRes<(Vec<u8>, Vec<Range<usize>>)> {
    generate_for(root, traced, Some(entry))
}

/// Callers have checked the tree with validate_node, validate_body or
/// parse_ir_body. Only the entry and physical end semantics differ here.
fn generate_for(
    root: &VmIR,
    traced: bool,
    entry: Option<VerifyEntryStack>,
) -> VmrtRes<(Vec<u8>, Vec<Range<usize>>)> {
    let mut emitter = Emitter {
        trace: traced.then(Vec::new),
        ..Emitter::default()
    };
    emitter.checks.begin(0, false);
    emitter.item(root);
    emitter.emit(root, Position::Root)?;
    emitter.checks.finish(emitter.bytes.len());
    emitter.checks.verify(&emitter.bytes, entry)?;
    Ok((emitter.bytes, emitter.trace.unwrap_or_default()))
}

impl Emitter {
    fn item(&mut self, node: &VmIR) {
        let form = node.opcode().expect("closed instruction").ir_form();
        if form != IrForm::ListTail {
            self.checks.item(
                self.bytes.len(),
                matches!(form, IrForm::Bytecodes | IrForm::RawOnly),
            );
        }
    }

    /// Conditions, operands and individual arms are independent, even
    /// when emitted as a single instruction. Only statement arms and
    /// loop bodies own the POP inserted by their parent.
    fn isolated(&mut self, node: &VmIR, pos: Position, result: bool) -> VmrtRes<(bool, Scope)> {
        let scope = self.checks.begin(self.bytes.len(), result);
        self.item(node);
        let exits = self.emit(node, pos)?;
        if !result && node.return_value() {
            self.bytes.push(POP as u8);
        }
        self.checks.finish(self.bytes.len());
        Ok((exits, scope))
    }

    fn operand(&mut self, node: &VmIR) -> VmrtErr {
        self.isolated(node, Position::Operand, true).map(|_| ())
    }

    /// Return the historical layout flag for omitting an else skip.
    /// The graph, not this flag, determines actual reachability.
    fn emit(&mut self, node: &VmIR, pos: Position) -> VmrtRes<bool> {
        if matches!(pos, Position::Operand) && !node.return_value() {
            return itr_err_fmt!(InstInvalid, "operand must return a value");
        }
        let start = self.bytes.len();
        let id = self.trace.as_mut().map(|trace| {
            trace.push(start..start);
            trace.len() - 1
        });
        let exits = match node.view() {
            IRView::Array(group) => self.group(group, pos)?,
            IRView::Triple(branch) if matches!(branch.inst, IRIF | IRIFR) => {
                self.branch(branch, pos)?
            }
            IRView::Double(pair) if pair.inst == IRWHILE => {
                self.while_loop(&pair.subx, &pair.suby)?;
                false
            }
            IRView::Leaf(leaf) if matches!(leaf.inst, IRBREAK | IRCONTINUE) => {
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
                self.checks.transfer(self.bytes.len(), scope.scope, false);
                let target = if leaf.inst == IRBREAK {
                    &mut scope.exit
                } else {
                    &mut scope.head
                };
                jump(&mut self.bytes, target, JMPSL);
                // Preserve the existing layout of branch skips adjacent to loop control.
                false
            }
            IRView::Leave { depth, value } => {
                self.leave(*depth, value.as_deref(), pos)?;
                true
            }
            IRView::Bytecodes(raw) => {
                self.bytes.extend_from_slice(&raw.codes);
                self.checks.raw(start..self.bytes.len());
                false
            }
            IRView::Ext(x) => match *x {},
            _ => {
                let opcode = self.instruction(node)?;
                matches!(opcode, RET | END | ERR | ABT | CODE_CALL)
            }
        };
        if let (Some(id), Some(trace)) = (id, &mut self.trace) {
            trace[id].end = self.bytes.len();
        }
        Ok(exits)
    }

    fn instruction(&mut self, node: &VmIR) -> VmrtRes<Bytecode> {
        let opcode = node.opcode().expect("closed instruction");
        let operands = node.operands();
        // The opcode-specific payload fixes the operand count.
        let mut state = Ok(());
        let mut first = true;
        node.for_each_child(|child| {
            if state.is_ok() {
                state =
                    if first && matches!(opcode, PUT | UNPACK) && matches!(child, VmIR::ROLL0(_)) {
                        self.emit(child, Position::Operand).map(|_| ())
                    } else {
                        self.operand(child)
                    };
                first = false;
            }
        });
        state?;
        let pc = self.bytes.len();
        self.bytes.push(opcode as u8);
        self.bytes.extend_from_slice(operands);
        if matches!(opcode, JMPS | JMPSL | BRS | BRSL | BRSLN) {
            self.checks.manual(pc);
        }
        if opcode.ir_form() == IrForm::RawOnly {
            self.checks.raw(pc..self.bytes.len());
        }
        Ok(opcode)
    }

    fn group(&mut self, group: &IRNodeArray, pos: Position) -> VmrtRes<bool> {
        let list = matches!(group.inst, IRLIST | IRLISTR);
        let result = group.inst.return_value();
        let group_start = self.bytes.len();
        let explicit = !list && !(group.inst == IRBLOCK && matches!(pos, Position::Root));
        if list || explicit {
            let scope = self.checks.begin(group_start, result);
            if explicit {
                self.blocks.push(Block {
                    scope,
                    result,
                    end: Label::default(),
                });
            }
        }
        let mut exits = false;
        for (i, child) in group.subs.iter().enumerate() {
            let tail = i + 1 == group.subs.len();
            // The independent IRBLOCKR tail inherits visible loop labels.
            let kind = Position::Statement {
                in_loop: pos.in_loop(),
            };
            self.item(child);
            exits = if group.inst == IRBLOCKR && tail {
                self.checks.tail(self.bytes.len());
                self.isolated(child, kind, true)?.0
            } else {
                self.emit(child, kind)?
            };
            if !list && child.return_value() && !(result && tail) {
                self.bytes.push(POP as u8);
            }
        }
        if list || explicit {
            self.checks.finish(self.bytes.len());
        }
        if explicit {
            let block = self.blocks.pop().expect("explicit block");
            if !block.end.0.is_empty() {
                let end = self.bytes.len();
                block.end.resolve(&mut self.bytes, end, "block exit")?;
                exits = false;
            }
        }
        Ok(exits)
    }

    fn leave(&mut self, depth: u8, value: Option<&VmIR>, pos: Position) -> VmrtErr {
        if !matches!(pos, Position::Statement { .. }) {
            return itr_err_fmt!(InstInvalid, "IRLEAVE requires a statement position");
        }
        let Some(id) = self.blocks.len().checked_sub(1 + depth as usize) else {
            return itr_err_fmt!(
                InstInvalid,
                "IRLEAVE target is outside the current function"
            );
        };
        if self.blocks[id].result != value.is_some() || value.is_some_and(|v| !v.return_value()) {
            return itr_err_fmt!(InstInvalid, "IRLEAVE result does not match target block");
        }
        if let Some(value) = value {
            self.operand(value)?;
        }
        self.checks
            .transfer(self.bytes.len(), self.blocks[id].scope, value.is_some());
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
        let location = if expression {
            Position::Operand
        } else {
            Position::Statement {
                in_loop: pos.in_loop(),
            }
        };
        let start = self.bytes.len();
        self.operand(&node.subx)?;
        let mut yes = Label::default();
        jump(&mut self.bytes, &mut yes, BRSL);
        let otherwise = self.bytes.len();
        let z = self.trace.as_ref().map_or(0, Vec::len);
        let (else_exits, else_scope) = self.isolated(&node.subz, location, expression)?;
        let mut done = Label::default();
        if !else_exits {
            jump(&mut self.bytes, &mut done, JMPSL);
        }
        let then = self.bytes.len();
        let y = self.trace.as_ref().map_or(0, Vec::len);
        let (then_exits, _) = self.isolated(&node.suby, location, expression)?;
        let end = self.bytes.len();
        if else_exits && then != end {
            // Layout assumes no fall-through. A manual branch could bypass
            // the final terminal item, landing inside the true arm.
            self.checks.require_exit(else_scope);
        }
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
        self.operand(cond)?;
        let mut scope = Loop::default();
        jump(&mut self.bytes, &mut scope.exit, BRSLN);
        let body_start = self.bytes.len();
        scope.scope = self.checks.begin(body_start, false);
        self.loops.push(scope);
        self.item(body);
        self.emit(body, Position::Statement { in_loop: true })?;
        if body.return_value() {
            self.bytes.push(POP as u8);
        }
        self.checks.finish(self.bytes.len());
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

//! Prove the result arity of IRLEAVE targets over the actual instruction
//! graph. Tracking heights relative to each block entry also protects any
//! pending operands of a surrounding expression. No analysis is added to
//! programs that use only the original IR instructions.

use std::collections::BTreeMap;
use std::ops::Range;
use vmwire::itr_err_fmt;
use vmwire::rt::bytecode::{decode_instruction, instructions, Instruction};
use vmwire::rt::verify::{StackShape, VerifyEntryStack};
use vmwire::rt::Bytecode::*;
use vmwire::rt::ItrErrCode::*;
use vmwire::rt::{VmrtErr, VmrtRes};

#[derive(Default)]
pub(super) struct ExitChecks {
    targets: Vec<Target>,
    leaves: BTreeMap<usize, usize>,
}

struct Target {
    range: Range<usize>,
    result: bool,
    nesting: usize,
}

impl ExitChecks {
    pub fn leave(&mut self, offset: usize, nesting: usize) {
        self.leaves.insert(offset, nesting);
    }

    pub fn target(&mut self, range: Range<usize>, result: bool, nesting: usize) {
        self.targets.push(Target {
            range,
            result,
            nesting,
        });
    }

    pub fn verify(&self, code: &[u8]) -> VmrtErr {
        if self.targets.is_empty() {
            return Ok(());
        }
        if code.len() > u16::MAX as usize {
            return itr_err_fmt!(CodeTooLong, "compiled IR code is too long");
        }
        let mut boundary = vec![false; code.len() + 1];
        // The end of a fragment is a legitimate target until the caller
        // performs the terminal-instruction check on the full function.
        boundary[code.len()] = true;
        let mut incoming = BTreeMap::<usize, Vec<usize>>::new();
        for decoded in instructions(code) {
            let ins = decoded?;
            boundary[ins.offset] = true;
            if let Some(dest) = destination(ins)? {
                incoming.entry(dest).or_default().push(ins.offset);
            }
        }
        for dest in incoming.keys() {
            match boundary.get(*dest) {
                Some(true) => {}
                Some(false) => return itr_err_fmt!(JumpInDataSeg, "jump in instruction payload"),
                None => return itr_err_fmt!(JumpOverflow, "jump outside function"),
            }
        }
        for target in &self.targets {
            // A raw jump into the middle of a block could bypass its
            // operand setup. A jump to its first instruction is safe.
            let range = &target.range;
            for (_, sources) in incoming.range(range.start + 1..range.end) {
                if sources.iter().any(|src| !range.contains(src)) {
                    return itr_err_fmt!(StackError, "jump enters the middle of an IRLEAVE block");
                }
            }
            target.verify(code, &self.leaves)?;
        }
        Ok(())
    }
}

impl Target {
    fn verify(&self, code: &[u8], leaves: &BTreeMap<usize, usize>) -> VmrtErr {
        let mut states: Vec<Option<StackShape>> = vec![None; self.range.len()];
        let mut work = vec![(self.range.start, StackShape::new(VerifyEntryStack::Empty))];
        while let Some((pc, mut stack)) = work.pop() {
            if pc == self.range.end {
                if stack.height() != Some(i32::from(self.result)) {
                    return itr_err_fmt!(StackError, "unbalanced IRLEAVE block at {}", pc);
                }
                continue;
            }
            if !self.range.contains(&pc) {
                // Break/continue may transfer control to an enclosing loop.
                if stack.height() != Some(0) {
                    return itr_err_fmt!(StackError, "unbalanced exit across IRLEAVE block");
                }
                continue;
            }
            let state = &mut states[pc - self.range.start];
            match state {
                None => *state = Some(stack),
                Some(old) => {
                    if !old.merge(stack)? {
                        continue;
                    }
                    stack = *old;
                }
            }
            let ins = decode_instruction(code, pc)?;
            if !stack.step(ins)? {
                return itr_err_fmt!(
                    StackError,
                    "unknown stack effect in IRLEAVE block at {}",
                    pc
                );
            }
            if matches!(ins.opcode, RET | END | ABT | ERR | CODE_CALL) {
                continue;
            }
            if let Some(dest) = destination(ins)? {
                // A leave targeting an outer scope is checked in that
                // scope's own walk, even if the two end offsets coincide.
                if leaves.get(&pc).is_some_and(|id| *id < self.nesting) {
                    continue;
                }
                work.push((dest, stack));
                if matches!(ins.opcode, JMPS | JMPSL | JMPL) {
                    continue;
                }
            }
            work.push((ins.end(), stack));
        }
        Ok(())
    }
}

fn destination(ins: Instruction<'_>) -> VmrtRes<Option<usize>> {
    let Some(target) = ins.jump_target() else {
        return Ok(None);
    };
    if target < 0 {
        return itr_err_fmt!(JumpOverflow, "jump before function");
    }
    Ok(Some(target as usize))
}

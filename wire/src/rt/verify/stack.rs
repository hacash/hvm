//! Track stack depth and statically known operands while walking a bytecode stream.

use super::{itr_err_code, itr_err_fmt, Bytecode, ItrErrCode, VerifyEntryStack, VmrtRes};
use crate::rt::bytecode::{instructions, ExecClass, HostKind, Instruction, StackEffect};

/// Abstract operand stack, relative to the current entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct StackShape {
    max_depth: usize,
    // Only OptionalArgv starts with two possible depths. The surviving
    // depths differ by one until an instruction excludes the smaller one.
    optional: bool,
    top_const_u16: Option<u16>,
}

impl StackShape {
    pub fn new(entry_stack: VerifyEntryStack) -> Self {
        let max_depth = match entry_stack {
            VerifyEntryStack::Empty => 0,
            VerifyEntryStack::Argv | VerifyEntryStack::OptionalArgv => 1,
            VerifyEntryStack::Shared(depth) => depth,
        };
        Self {
            max_depth,
            optional: entry_stack == VerifyEntryStack::OptionalArgv,
            top_const_u16: None,
        }
    }

    /// A single known height, with no assumptions about the top value.
    /// The abstract height must fit the signed result of `height()`.
    /// Actual capacity is enforced independently by the execution engine.
    pub fn exact(depth: usize) -> VmrtRes<Self> {
        check_height(depth)?;
        Ok(Self::new(VerifyEntryStack::Shared(depth)))
    }

    fn apply_effect(&mut self, inst: Bytecode, input: usize, output: usize) -> VmrtRes<()> {
        check_height(self.max_depth)?;
        let Some(remaining) = self.max_depth.checked_sub(input) else {
            return Err(stack_underflow(inst, input, self.max_depth));
        };
        let Some(next) = remaining.checked_add(output) else {
            return itr_err_fmt!(ItrErrCode::StackError, "stack height overflow");
        };
        check_height(next)?;
        self.optional &= remaining != 0;
        self.max_depth = next;
        self.top_const_u16 = None;
        Ok(())
    }
}

fn check_height(depth: usize) -> VmrtRes<()> {
    if depth > i32::MAX as usize {
        return itr_err_fmt!(
            ItrErrCode::StackError,
            "stack height exceeds analysis range"
        );
    }
    Ok(())
}

fn stack_underflow(inst: Bytecode, input: usize, available: usize) -> crate::rt::error::ItrErr {
    crate::rt::error::ItrErr::new(
        ItrErrCode::StackError,
        &format!(
            "bytecode {:?} requires {} stack values but only {} available",
            inst, input, available
        ),
    )
}

fn is_external_stack_boundary(inst: Bytecode) -> bool {
    matches!(
        inst.exec_class(),
        ExecClass::Host(HostKind::Action | HostKind::Native | HostKind::UserCall)
    )
}

/// Dynamic stack instructions whose immediates have a minimum value.
/// Legacy Bytecode checks these only when stepping the linear prefix.
/// VmIR checks them across the entire stream, including unreachable code.
pub(super) fn check_stack_parameter(inst: Bytecode, args: &[u8]) -> VmrtRes<()> {
    use Bytecode::*;
    let (name, minimum) = match inst {
        DUPN => ("dupn", 2),
        REV => ("reverse", 2),
        JOIN => ("join", 3),
        _ => return Ok(()),
    };
    if args[0] < minimum {
        return itr_err_fmt!(
            ItrErrCode::StackError,
            "inst {} param must be at least {}",
            name,
            minimum
        );
    }
    Ok(())
}

impl StackShape {
    /// Exact height when all paths agree.
    pub fn height(&self) -> Option<i32> {
        if self.optional {
            return None;
        }
        i32::try_from(self.max_depth).ok()
    }

    /// Intersect top-of-stack facts, rejecting different incoming heights.
    /// Returns true when a successor needs to be analyzed again.
    pub fn merge(&mut self, other: Self) -> VmrtRes<bool> {
        check_height(self.max_depth)?;
        if self.max_depth != other.max_depth || self.optional != other.optional {
            return itr_err_fmt!(
                ItrErrCode::StackError,
                "inconsistent stack height at branch target"
            );
        }
        let changed = self.top_const_u16.is_some() && self.top_const_u16 != other.top_const_u16;
        if changed {
            self.top_const_u16 = None;
        }
        Ok(changed)
    }

    /// Apply one decoded instruction. False means that arity cannot be
    /// determined statically. Each verifier decides where to stop at jumps,
    /// host boundaries or an unknown arity.
    pub fn step(&mut self, ins: Instruction<'_>) -> VmrtRes<bool> {
        self.advance(ins, false)
    }

    /// VmIR preserves the known counter across NOP and ROLL0. An unknown
    /// arity (`false`) cannot establish a successful VmIR path.
    pub fn step_ir(&mut self, ins: Instruction<'_>) -> VmrtRes<bool> {
        self.advance(ins, true)
    }

    fn advance(&mut self, ins: Instruction<'_>, ir: bool) -> VmrtRes<bool> {
        use Bytecode::*;
        let inst = ins.opcode;
        if ins.operands.len() != usize::from(inst.metadata().param) {
            return itr_err_code!(ItrErrCode::InstParamsErr);
        }
        check_stack_parameter(inst, ins.operands)?;
        let (input, output) = match inst.stack_effect() {
            StackEffect::Fixed { input, output } => (usize::from(input), usize::from(output)),
            StackEffect::DupN => {
                let n = usize::from(ins.operands[0]);
                (n, n * 2)
            }
            StackEffect::PopN => (usize::from(ins.operands[0]), 0),
            StackEffect::Roll => {
                let n = usize::from(ins.operands[0]) + 1;
                (n, n)
            }
            StackEffect::Reverse => {
                let n = usize::from(ins.operands[0]);
                (n, n)
            }
            StackEffect::Join => (usize::from(ins.operands[0]), 1),
            StackEffect::Pack => {
                let Some(arity) = self.top_const_u16 else {
                    if ir {
                        // Require the counter itself, but never manufacture a
                        // normal successor when its value is unknown.
                        check_height(self.max_depth)?;
                        if self.max_depth == 0 {
                            return Err(stack_underflow(inst, 1, 0));
                        }
                    } else {
                        self.apply_effect(inst, 1, 1)?;
                    }
                    return Ok(false);
                };
                if arity == 0 {
                    return itr_err_code!(ItrErrCode::CompoPackError);
                }
                (usize::from(arity) + 1, 1)
            }
            StackEffect::Reserved | StackEffect::IrOnly => {
                if ir {
                    return itr_err_code!(ItrErrCode::InstInvalid);
                }
                // Preserve step's historical behavior for non-runtime inputs.
                // Execution admission and fragment inference exclude these.
                let meta = inst.metadata();
                if meta.input == 255 || meta.output == 255 {
                    return Ok(false);
                }
                (usize::from(meta.input), usize::from(meta.output))
            }
        };
        let top = match inst {
            P0 => Some(0),
            P1 => Some(1),
            P2 => Some(2),
            P3 => Some(3),
            PU8 => Some(u16::from(ins.operands[0])),
            PU16 => Some(u16::from_be_bytes([ins.operands[0], ins.operands[1]])),
            DUP | DUPN => self.top_const_u16,
            NOP | ROLL0 if ir => self.top_const_u16,
            _ => None,
        };
        self.apply_effect(inst, input, output)?;
        self.top_const_u16 = top;
        Ok(true)
    }
}

/// Infer the exact normal fall-through height of emitted instructions,
/// starting at relative depth zero. A stack underflow or a decoding error
/// is reported as an error. Unknown arity, control transfers, host calls
/// and IR-only instructions stop analysis with `Ok(None)`. Bytes beyond
/// that boundary are not decoded. For example, the result of a PACKMAP
/// describes its height on success without checking that items form pairs.
///
/// This does not establish type correctness, reachability, or the result
/// convention of an enclosing IR node. It does not perform admission.
pub fn infer_fragment_stack(codes: &[u8]) -> VmrtRes<Option<i32>> {
    use Bytecode::*;
    let mut state = StackShape::new(VerifyEntryStack::Empty);
    for instruction in instructions(codes) {
        let ins = instruction?;
        match ins.opcode.exec_class() {
            ExecClass::Host(_) | ExecClass::IrOnly | ExecClass::Reserved => return Ok(None),
            ExecClass::Control if !matches!(ins.opcode, AST | REQ | BURN | NOP) => return Ok(None),
            _ => {}
        }
        // A single DUPN can add up to 255 values. Callers may supply
        // slices larger than any admissible function body.
        if state.max_depth > i32::MAX as usize - 255 || !state.step(ins)? {
            return Ok(None);
        }
    }
    Ok(state.height())
}

/// Check only the straight-line prefix of an ordinary runtime body.
pub(super) fn verify_linear_stack_effects(
    codes: &[u8],
    entry_stack: VerifyEntryStack,
) -> VmrtRes<()> {
    use Bytecode::*;
    let mut state = StackShape::new(entry_stack);
    check_height(state.max_depth)?;
    for instruction in instructions(codes) {
        let ins = instruction?;
        if is_external_stack_boundary(ins.opcode) || matches!(ins.opcode, JMPL | JMPS | JMPSL) {
            return Ok(());
        }
        if !state.step(ins)? || matches!(ins.opcode, BRL | BRS | BRSL | BRSLN) {
            return Ok(());
        }
    }
    Ok(())
}

/// Lightweight literal FIN stack sanity check (old
/// `verify_literal_fin_stack_prefix`).
pub(super) fn verify_literal_fin_stack_prefix(codes: &[u8]) -> VmrtRes<()> {
    use Bytecode::*;
    const ENTRY_STACK_ALLOWANCE: usize = 1;
    let mut depth = ENTRY_STACK_ALLOWANCE;
    for instruction in instructions(codes) {
        let inst = instruction?.opcode;
        let meta = inst.metadata();

        if matches!(
            inst,
            PU8 | PU16 | PBUF | PBUFL | P0 | P1 | P2 | P3 | PNIL | PNBUF | PTRUE | PFALSE
        ) {
            depth += 1;
            continue;
        }

        if inst.is_fin_family() {
            let input = usize::from(meta.input);
            if depth < input {
                return Err(stack_underflow(inst, input, depth));
            }
        }
        break;
    }
    Ok(())
}

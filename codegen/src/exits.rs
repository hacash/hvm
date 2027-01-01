//! Structural proof over the patched instruction graph. A region is an
//! independent stack baseline. It also owns a sequence of legal entry points
//! for handwritten jumps. Equal byte offsets do not imply equal identities.
use std::ops::Range;
use vmwire::itr_err_fmt;
use vmwire::rt::bytecode::{decode_instruction, instructions, ExecClass, Instruction, StackEffect};
use vmwire::rt::verify::{StackShape, VerifyEntryStack};
use vmwire::rt::Bytecode::*;
use vmwire::rt::ItrErrCode::*;
use vmwire::rt::{VmrtErr, VmrtRes};

pub(super) type Scope = usize;

#[derive(Default)]
struct Region {
    parent: Scope,
    range: Range<usize>,
    result: bool,
    // A BLOCKR has no public end, even when shared with an inner list:
    // only its mandatory value or a structured LEAVE can complete it.
    entries: Vec<usize>,
    tail: Option<usize>,
    // An omitted else skip must not permit a normal path into the true arm.
    forbid_normal: bool,
}

#[derive(Clone, Copy)]
struct Transfer {
    target: Scope,
    carried: bool,
}

struct RawRun {
    owner: Scope,
    range: Range<usize>,
}

#[derive(Default)]
pub(super) struct ExitChecks {
    regions: Vec<Region>,
    active: Scope,
    transfers: Vec<(usize, Transfer)>,
    manual: Vec<(usize, Scope)>,
    raw: Vec<RawRun>,
    adjacent_raw: bool,
}

impl ExitChecks {
    pub fn begin(&mut self, start: usize, result: bool) -> Scope {
        let id = self.regions.len();
        self.regions.push(Region {
            parent: self.active,
            range: start..start,
            result,
            ..Region::default()
        });
        self.active = id;
        self.adjacent_raw = false;
        id
    }

    pub fn finish(&mut self, end: usize) {
        let region = &mut self.regions[self.active];
        region.range.end = end;
        self.active = region.parent;
        self.adjacent_raw = false;
    }

    pub fn item(&mut self, pc: usize, raw: bool) {
        self.regions[self.active].entries.push(pc);
        if !raw {
            self.adjacent_raw = false;
        }
    }

    pub fn tail(&mut self, pc: usize) {
        self.regions[self.active].tail = Some(pc);
    }

    pub fn require_exit(&mut self, id: Scope) {
        self.regions[id].forbid_normal = true;
    }

    pub fn transfer(&mut self, pc: usize, target: Scope, carried: bool) {
        self.transfers.push((pc, Transfer { target, carried }));
    }

    pub fn manual(&mut self, pc: usize) {
        self.manual.push((pc, self.active));
    }

    /// Only consecutive raw fragments belonging to the same direct sequence
    /// share a terminal suffix. A zero-byte structured item still separates them.
    pub fn raw(&mut self, range: Range<usize>) {
        if range.is_empty() {
            return;
        }
        if self.adjacent_raw {
            if let Some(last) = self.raw.last_mut() {
                if last.owner == self.active && last.range.end == range.start {
                    last.range.end = range.end;
                    return;
                }
            }
        }
        self.raw.push(RawRun {
            owner: self.active,
            range,
        });
        self.adjacent_raw = true;
    }

    pub fn verify(mut self, code: &[u8], entry: Option<VerifyEntryStack>) -> VmrtErr {
        if code.len() > u16::MAX as usize {
            return itr_err_fmt!(
                CodeTooLong,
                "compiled IR code is {} bytes, over the {}-byte (u16) code segment ceiling \
                 — split the function into smaller functions",
                code.len(),
                u16::MAX
            );
        }
        let graph = self.layout(code, entry.is_some())?;
        // A child must prove its own contract even if a parent skips it.
        // Walking the actual bytes in every enclosing region propagates
        // only reachable child exits, including their pending parent slots.
        for (id, region) in self.regions.iter().enumerate().skip(1).rev() {
            region.verify(id, &graph, StackShape::exact(0)?)?;
        }
        let Some(entry) = entry else {
            return Ok(());
        };
        let root = &self.regions[0];
        let run = |depth| root.verify(0, &graph, StackShape::exact(depth)?);
        match entry {
            VerifyEntryStack::Empty => run(0),
            VerifyEntryStack::Argv => run(1),
            VerifyEntryStack::Shared(0) => {
                itr_err_fmt!(StackError, "shared entry needs an argument slot")
            }
            VerifyEntryStack::Shared(n) => run(n),
            VerifyEntryStack::OptionalArgv => run(0).or_else(|_| run(1)),
        }
    }

    fn layout<'a>(&mut self, code: &'a [u8], body: bool) -> VmrtRes<Graph<'a>> {
        let mut graph = Graph {
            code,
            body,
            transfers: vec![None; code.len()],
            need: vec![None; code.len()],
            innermost_start: vec![0; code.len() + 1],
        };
        for (id, region) in self.regions.iter().enumerate() {
            if !region.range.is_empty() {
                graph.innermost_start[region.range.start] = id;
            }
        }
        for &(pc, transfer) in &self.transfers {
            graph.transfers[pc] = Some(transfer);
        }
        let mut boundary = vec![false; code.len() + 1];
        boundary[code.len()] = !body;
        let mut jumps = Vec::new();
        let mut run_index = 0;
        let mut run_ins = Vec::new();
        for decoded in instructions(code) {
            let ins = decoded?;
            let pc = ins.offset;
            boundary[pc] = true;
            if let Some(dest) = ins.jump_target() {
                if dest < 0 || dest as usize > code.len() || (body && dest as usize == code.len()) {
                    return itr_err_fmt!(JumpOverflow, "jump outside function at {}", pc);
                }
                jumps.push(dest as usize);
            }
            if let Some(run) = self.raw.get(run_index) {
                if run.range.contains(&pc) {
                    self.regions[run.owner].entries.push(pc);
                    if ins.jump_target().is_some() {
                        self.manual.push((pc, run.owner));
                    }
                    run_ins.push(ins);
                    if ins.end() == run.range.end {
                        graph.terminal_suffixes(&run_ins);
                        run_ins.clear();
                        run_index += 1;
                    }
                }
            }
        }
        for dest in jumps {
            if !boundary[dest] {
                return itr_err_fmt!(JumpInDataSeg, "jump into instruction payload at {}", dest);
            }
        }
        for region in &mut self.regions {
            region.entries.sort_unstable();
        }
        for &(pc, owner) in &self.manual {
            let region = &self.regions[owner];
            let Some(dest) = decode_instruction(code, pc)?.jump_target() else {
                continue;
            };
            let dest = dest as usize;
            let allowed = if dest == region.range.end {
                region.tail.is_none()
            } else {
                region.entries.binary_search(&dest).is_ok()
            };
            if !allowed {
                return itr_err_fmt!(
                    StackError,
                    "jump at {} bypasses an IR boundary at {}",
                    pc,
                    dest
                );
            }
        }
        Ok(graph)
    }
}

struct Graph<'a> {
    code: &'a [u8],
    body: bool,
    transfers: Vec<Option<Transfer>>,
    need: Vec<Option<i32>>,
    innermost_start: Vec<Scope>,
}

impl Graph<'_> {
    /// A fixed, straight suffix that cannot resume in the caller has only
    /// a minimum input requirement. Never relax a join across its boundary.
    fn terminal_suffixes(&mut self, run: &[Instruction<'_>]) {
        let mut next = None;
        for &ins in run.iter().rev() {
            let op = ins.opcode;
            next = match op {
                END | ABT => Some(0),
                RET | ERR => Some(1),
                _ => match (next, op.stack_effect()) {
                    (Some(n), StackEffect::Fixed { input, output })
                        if !matches!(op.exec_class(), ExecClass::Host(_))
                            && (op.exec_class() != ExecClass::Control
                                || matches!(op, NOP | AST | REQ | BURN)) =>
                    {
                        Some(i32::from(input) + (n - i32::from(output)).max(0))
                    }
                    _ => None,
                },
            };
            self.need[ins.offset] = next;
        }
    }
}

impl Region {
    fn verify(&self, id: Scope, graph: &Graph<'_>, initial: StackShape) -> VmrtErr {
        let mut states: Vec<Option<StackShape>> = vec![None; self.range.len()];
        let mut work = vec![(self.range.start, initial)];
        while let Some((pc, mut stack)) = work.pop() {
            if pc == self.range.end {
                if self.forbid_normal {
                    return itr_err_fmt!(StackError, "else path falls into the true arm at {}", pc);
                }
                if id != 0 && stack.height() != Some(i32::from(self.result)) {
                    return itr_err_fmt!(StackError, "unbalanced IR region at {}", pc);
                }
                continue;
            }
            if !self.range.contains(&pc) {
                return itr_err_fmt!(StackError, "control escaped an IR region at {}", pc);
            }
            if self.tail == Some(pc) && stack.height() != Some(0) {
                return itr_err_fmt!(StackError, "IRBLOCKR tail has pending operands at {}", pc);
            }
            if graph.innermost_start[pc] <= id {
                if let Some(need) = graph.need[pc] {
                    if stack.height().is_none_or(|h| h < need) {
                        return itr_err_fmt!(
                            StackError,
                            "raw terminal suffix at {} needs {} values",
                            pc,
                            need
                        );
                    }
                    continue;
                }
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
            let ins = decode_instruction(graph.code, pc)?;
            if !stack.step_ir(ins)? {
                return itr_err_fmt!(StackError, "unknown stack effect at {}", pc);
            }
            if matches!(ins.opcode, RET | END | ABT | ERR | CODE_CALL | NT)
                || (graph.body && ins.end() == graph.code.len() && ins.opcode.is_user_call_inst())
            {
                continue;
            }
            if let Some(dest) = ins.jump_target() {
                if let Some(exit) = graph.transfers[pc] {
                    // Preorder scope IDs order all ancestors of this PC.
                    // A crossed scope stops here, regardless of whether the
                    // numerical destination aliases its own end or entry.
                    if id >= exit.target {
                        if stack.height() != Some(i32::from(exit.carried)) {
                            return itr_err_fmt!(
                                StackError,
                                "pending operands across structured exit at {}",
                                pc
                            );
                        }
                        continue;
                    }
                }
                work.push((dest as usize, stack));
                if matches!(ins.opcode, JMPS | JMPSL | JMPL) {
                    continue;
                }
            }
            work.push((ins.end(), stack));
        }
        Ok(())
    }
}

//! Only frame-local data. The host owns all authority and call bindings.
use vmwire::rt::Value;

mod heap;
mod locals;
mod operand;
mod stack;

pub struct Work {
    pub pc: usize,
    pub(crate) ops: Vec<Value>,
    pub(crate) locals: Vec<Value>,
    pub(crate) heap: Vec<u8>,
    ops_cap: usize,
    loc_cap: usize,
}

impl Work {
    pub fn new(ops: Vec<Value>, ops_cap: usize, loc_cap: usize) -> Self {
        Self {
            pc: 0,
            ops,
            locals: Vec::new(),
            heap: Vec::new(),
            ops_cap,
            loc_cap,
        }
    }
    pub fn available(&self) -> (usize, usize) {
        (
            self.ops_cap.saturating_sub(self.ops.len()),
            self.loc_cap.saturating_sub(self.locals.len()),
        )
    }
    pub fn operands(&self) -> &[Value] {
        &self.ops
    }
    /// Borrow initialized slots without gaining the ability to resize them.
    pub fn operands_mut(&mut self) -> &mut [Value] {
        &mut self.ops
    }
    pub fn locals(&self) -> &[Value] {
        &self.locals
    }
    pub fn heap(&self) -> &[u8] {
        &self.heap
    }
    pub fn heap_mut(&mut self) -> &mut [u8] {
        &mut self.heap
    }
    pub fn drain_tail(&mut self, at: usize) -> std::vec::Drain<'_, Value> {
        self.ops.drain(at..)
    }
}

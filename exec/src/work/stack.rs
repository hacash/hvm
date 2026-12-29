//! Operand stack operations and capacity checks.

use super::Work;
use vmwire::rt::{itr_err_code, itr_err_fmt, ItrErr, ItrErrCode, Value};

impl Work {
    pub fn pop(&mut self) -> vmwire::rt::VmrtRes<Value> {
        self.ops
            .pop()
            .ok_or_else(|| ItrErr::code(ItrErrCode::StackError))
    }

    pub fn peek(&mut self) -> vmwire::rt::VmrtRes<&mut Value> {
        self.ops
            .last_mut()
            .ok_or_else(|| ItrErr::code(ItrErrCode::StackError))
    }

    /// The frame's remaining operand capacity is a hard
    /// `OutOfStack` boundary.
    pub fn push(&mut self, v: Value) -> vmwire::rt::VmrtRes<()> {
        Self::push_checked(&mut self.ops, self.ops_cap, v)
    }

    pub fn push_checked(ops: &mut Vec<Value>, limit: usize, v: Value) -> vmwire::rt::VmrtErr {
        if ops.len() >= limit {
            return itr_err_code!(ItrErrCode::OutOfStack);
        }
        ops.push(v);
        Ok(())
    }

    pub fn roll(&mut self, x: u8) -> vmwire::rt::VmrtRes<()> {
        // Remove the item at `len - (x + 1)` and push
        // it back on top (x = 0 is a no-op on the top slot).
        let idx = self
            .ops
            .len()
            .checked_sub(x as usize + 1)
            .ok_or_else(|| ItrErr::code(ItrErrCode::OutOfStack))?;
        let item = self.ops.remove(idx);
        self.push(item)
    }

    pub fn dupn(&mut self, n: u8) -> vmwire::rt::VmrtRes<()> {
        if n < 2 {
            return itr_err_fmt!(ItrErrCode::StackError, "inst dupn param must be at least 2");
        }
        let len = self.ops.len();
        if n as usize > len {
            return itr_err_fmt!(ItrErrCode::StackError, "dupn length overflow");
        }
        if n as usize > self.ops_cap.saturating_sub(len) {
            return itr_err_code!(ItrErrCode::OutOfStack);
        }
        self.ops.extend_from_within(len - n as usize..);
        Ok(())
    }

    pub fn reverse(&mut self, n: u8) -> vmwire::rt::VmrtRes<()> {
        if n < 2 {
            return itr_err_fmt!(
                ItrErrCode::StackError,
                "inst reverse param must be at least 2"
            );
        }
        let len = self.ops.len();
        if n as usize > len {
            return itr_err_code!(ItrErrCode::StackError);
        }
        self.ops[len - n as usize..].reverse();
        Ok(())
    }
}

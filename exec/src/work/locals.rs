//! Allocated local slots. A write cannot grow the local array.

use super::Work;
use vmwire::rt::{itr_err_code, ItrErr, ItrErrCode, Value};

impl Work {
    /// Only ALLOC can grow the locals array.
    pub fn local_save(&mut self, idx: u16, v: Value) -> vmwire::rt::VmrtRes<()> {
        *self.local_slot_mut(idx as usize)? = v;
        Ok(())
    }

    /// A missing slot reports OutOfStack.
    pub fn local_load(&self, idx: usize) -> vmwire::rt::VmrtRes<Value> {
        self.locals
            .get(idx)
            .cloned()
            .ok_or_else(|| ItrErr::code(ItrErrCode::OutOfStack))
    }

    /// Borrow a local slot for in-place operations.
    pub fn local_slot_mut(&mut self, idx: usize) -> vmwire::rt::VmrtRes<&mut Value> {
        self.locals
            .get_mut(idx)
            .ok_or_else(|| ItrErr::code(ItrErrCode::OutOfStack))
    }

    /// Allocate zeroed slots up to the remaining local capacity.
    pub fn local_alloc(&mut self, num: u8) -> vmwire::rt::VmrtRes<()> {
        let tsz = self
            .locals
            .len()
            .checked_add(num as usize)
            .ok_or_else(|| ItrErr::code(ItrErrCode::OutOfStack))?;
        if tsz > self.loc_cap {
            return itr_err_code!(ItrErrCode::OutOfStack);
        }
        self.locals.resize(tsz, Value::Nil);
        Ok(())
    }
}

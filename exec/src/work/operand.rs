//! Read immediate operands and advance the program counter.

use super::Work;
use vmwire::rt::{itr_err_code, ItrErr, ItrErrCode, Value};

impl Work {
    pub fn read_u8(&mut self, code: &[u8]) -> vmwire::rt::VmrtRes<u8> {
        let byte = *code
            .get(self.pc)
            .ok_or_else(|| ItrErr::code(ItrErrCode::CodeOverflow))?;
        self.pc += 1;
        Ok(byte)
    }

    pub fn read_u16(&mut self, code: &[u8]) -> vmwire::rt::VmrtRes<u16> {
        let end = self.pc + 2;
        if end > code.len() {
            return itr_err_code!(ItrErrCode::CodeOverflow);
        }
        let value = u16::from_be_bytes([code[self.pc], code[self.pc + 1]]);
        self.pc = end;
        Ok(value)
    }

    pub fn read_buffer(&mut self, code: &[u8], len: usize) -> vmwire::rt::VmrtRes<Value> {
        let end = self.pc + len;
        if end > code.len() {
            return itr_err_code!(ItrErrCode::CodeOverflow);
        }
        let bytes = code[self.pc..end].to_vec();
        self.pc = end;
        Ok(Value::Bytes(bytes))
    }

    pub fn jump_relative(&mut self, offset: isize) -> vmwire::rt::VmrtErr {
        let target = (self.pc as isize).saturating_add(offset);
        if target < 0 {
            return itr_err_code!(ItrErrCode::CodeOverflow);
        }
        self.pc = target as usize;
        Ok(())
    }
}

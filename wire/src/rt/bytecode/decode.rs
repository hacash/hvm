//! Borrowed instruction boundaries. This layer decodes only. The execution
//! verifier and the IR fragment checker impose their own opcode policies.
use super::{Bytecode, IrForm};
use crate::rt::{ItrErr, ItrErrCode, VmrtRes};

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Instruction<'a> {
    pub offset: usize,
    pub opcode: Bytecode,
    /// All fixed operand bytes, including the PBUF/PBUFL length field.
    pub operands: &'a [u8],
    /// Only PBUF/PBUFL have a variable-length payload.
    pub payload: &'a [u8],
}

/// The range of a truncated instruction is preserved for source diagnostics.
#[derive(Debug)]
pub enum DecodeError {
    Invalid(ItrErr),
    Truncated {
        opcode: Bytecode,
        start: usize,
        end: usize,
        payload: bool,
    },
}

impl From<DecodeError> for ItrErr {
    fn from(e: DecodeError) -> Self {
        match e {
            DecodeError::Invalid(e) => e,
            DecodeError::Truncated { .. } => ItrErr::code(ItrErrCode::InstParamsErr),
        }
    }
}

impl Bytecode {
    /// The caller has already checked the fixed operand width.
    pub(crate) fn payload_len(self, operands: &[u8]) -> usize {
        if self.ir_form() == IrForm::Buffer {
            match *operands {
                [len] => len as usize,
                [hi, lo] => u16::from_be_bytes([hi, lo]) as usize,
                _ => unreachable!("invalid buffer length width"),
            }
        } else {
            0
        }
    }
}

impl<'a> Instruction<'a> {
    #[inline]
    pub fn decode(bytes: &'a [u8], offset: usize) -> Result<Self, DecodeError> {
        let raw = bytes
            .get(offset)
            .ok_or_else(|| DecodeError::Invalid(ItrErr::code(ItrErrCode::CodeOverflow)))?;
        let opcode = Bytecode::try_from_u8(*raw).map_err(DecodeError::Invalid)?;
        Self::after_opcode(bytes, offset, opcode)
    }

    /// Callers can reject reserved opcodes before attempting to read parameters.
    #[inline]
    pub(crate) fn after_opcode(
        bytes: &'a [u8],
        offset: usize,
        opcode: Bytecode,
    ) -> Result<Self, DecodeError> {
        let start = offset + 1;
        let end = start + usize::from(opcode.metadata().param);
        let operands = bytes.get(start..end).ok_or(DecodeError::Truncated {
            opcode,
            start,
            end,
            payload: false,
        })?;
        let size = opcode.payload_len(operands);
        let payload = bytes.get(end..end + size).ok_or(DecodeError::Truncated {
            opcode,
            start: end,
            end: end + size,
            payload: true,
        })?;
        Ok(Self {
            offset,
            opcode,
            operands,
            payload,
        })
    }

    /// Includes the opcode itself, so an instruction is never empty.
    #[allow(clippy::len_without_is_empty)]
    #[inline]
    pub fn len(&self) -> usize {
        1 + self.operands.len() + self.payload.len()
    }

    /// Signed so both verifiers can distinguish underflow from a valid
    /// target. Bounds and instruction alignment require the full body.
    #[inline]
    pub fn jump_target(&self) -> Option<isize> {
        use Bytecode::*;
        let p = self.operands;
        let next = self.end() as isize;
        match self.opcode {
            JMPS | BRS => Some(next + p[0] as i8 as isize),
            JMPSL | BRSL | BRSLN => Some(next + i16::from_be_bytes([p[0], p[1]]) as isize),
            JMPL | BRL => Some(u16::from_be_bytes([p[0], p[1]]) as isize),
            _ => None,
        }
    }

    #[inline]
    pub fn end(&self) -> usize {
        self.offset + self.len()
    }
}

#[inline]
pub fn decode_instruction(bytes: &[u8], offset: usize) -> VmrtRes<Instruction<'_>> {
    Instruction::decode(bytes, offset).map_err(Into::into)
}

/// Stop at the first bad boundary. No resynchronization is attempted in data.
#[inline]
pub fn instructions(bytes: &[u8]) -> impl Iterator<Item = VmrtRes<Instruction<'_>>> {
    let mut offset = 0;
    std::iter::from_fn(move || {
        if offset >= bytes.len() {
            return None;
        }
        let result = decode_instruction(bytes, offset);
        offset = result.as_ref().map(Instruction::end).unwrap_or(bytes.len());
        Some(result)
    })
}

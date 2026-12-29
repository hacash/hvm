//! Structured packaging diagnostics. The VM exposes the underlying ItrErr;
//! offline tools can also explain which part of the image needs attention.

use crate::rt::{ItrErr, ItrErrCode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackReason {
    MalformedElf,
    Linkage,
    Relocation,
    SegmentLayout,
    IsaProfile,
    Instruction,
    Memory,
    ImageSize,
    Container,
}

#[derive(Debug)]
pub struct PackError {
    pub reason: PackReason,
    pub error: ItrErr,
}

impl PackReason {
    pub(super) fn wrap(self, error: ItrErr) -> PackError {
        PackError {
            reason: self,
            error,
        }
    }

    pub(super) fn invalid(self, message: &str) -> PackError {
        self.wrap(ItrErr::new(ItrErrCode::ContractError, message))
    }
}

impl From<PackError> for ItrErr {
    fn from(value: PackError) -> Self {
        value.error
    }
}

impl std::fmt::Display for PackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

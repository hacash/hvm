//! Container opcodes. Creation, inspection and editing have different stack effects.
//! Mutation helpers enforce limits on shared values.

pub(super) mod create;
pub(super) mod edit;
mod mutation;
pub(super) mod read;

//! XLG stores a comparison on the stack. XOP writes its arithmetic result into a local.

use super::super::logic::{logical_pair, ordered_error};
use crate::math::scalar::checked_binary;
use vmwire::rt::value::Value;
use vmwire::rt::{Bytecode, VmrtRes};

/// XLG compares a local with the top operand and replaces the operand.
pub(crate) fn local_logic(op: Bytecode, slot: &Value, value: &mut Value) -> VmrtRes<()> {
    *value = logical_pair(op, slot, value, || ordered_error(slot, &*value))?;
    Ok(())
}

/// XOP writes the checked arithmetic result into the local. Only
/// arithmetic_args2 normalizes the widths.
pub(crate) fn local_operand(op: Bytecode, slot: &mut Value, value: &mut Value) -> VmrtRes<()> {
    let (lx, ry) = Value::arithmetic_args2(slot, value)?;
    *slot = checked_binary(op, &lx, &ry)?;
    Ok(())
}

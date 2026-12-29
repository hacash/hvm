//! Promote two, three or four arithmetic operands to a common integer width.

use super::Value;
use crate::rt::{uint, ItrErr, ItrErrCode, ValueTy, VmrtErr, VmrtRes};

impl Value {
    fn same_width_err(values: &[&mut Value]) -> ItrErr {
        ItrErr::new(
            ItrErrCode::CastFail,
            &format!(
                "cannot do arithmetic cast between {}",
                values
                    .iter()
                    .map(|v| v.render())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
    }

    /// Validate every tag before mutating any operand. A bad trailing
    /// operand must leave earlier values and the diagnostic unchanged.
    fn promote<const N: usize>(values: [&mut Value; N]) -> VmrtErr {
        let bits = values
            .iter()
            .try_fold(ValueTy::U8, |ty, v| uint::common_type(ty, v.ty()))
            .and_then(|ty| ty.uint_bits())
            .ok_or_else(|| Self::same_width_err(&values))?;
        for v in values {
            if v.ty().uint_bits() != Some(bits) {
                v.cast_width(bits)?;
            }
        }
        Ok(())
    }

    pub fn cast_same_uint_width2(x: &mut Value, y: &mut Value) -> VmrtErr {
        Self::promote([x, y])
    }

    pub fn cast_same_uint_width3(x: &mut Value, y: &mut Value, z: &mut Value) -> VmrtErr {
        Self::promote([x, y, z])
    }

    pub fn cast_same_uint_width4(
        w: &mut Value,
        x: &mut Value,
        y: &mut Value,
        z: &mut Value,
    ) -> VmrtErr {
        Self::promote([w, x, y, z])
    }

    /// Arithmetic operand normalization (old `arithmetic_args2`).
    pub fn arithmetic_args2(x: &Value, y: &Value) -> VmrtRes<(Value, Value)> {
        let mut lx = x.to_uint_value()?;
        let mut ry = y.to_uint_value()?;
        Self::cast_same_uint_width2(&mut lx, &mut ry)?;
        Ok((lx, ry))
    }

    /// Arithmetic operand normalization over four operands (old
    /// `arithmetic_args4`).
    pub fn arithmetic_args4(
        w: &Value,
        x: &Value,
        y: &Value,
        z: &Value,
    ) -> VmrtRes<(Value, Value, Value, Value)> {
        let mut lw = w.to_uint_value()?;
        let mut lx = x.to_uint_value()?;
        let mut my = y.to_uint_value()?;
        let mut rz = z.to_uint_value()?;
        Self::cast_same_uint_width4(&mut lw, &mut lx, &mut my, &mut rz)?;
        Ok((lw, lx, my, rz))
    }

    /// Arithmetic operand normalization (old `arithmetic_args3`).
    pub fn arithmetic_args3(x: &Value, y: &Value, z: &Value) -> VmrtRes<(Value, Value, Value)> {
        let mut lx = x.to_uint_value()?;
        let mut my = y.to_uint_value()?;
        let mut rz = z.to_uint_value()?;
        Self::cast_same_uint_width3(&mut lx, &mut my, &mut rz)?;
        Ok((lx, my, rz))
    }
}

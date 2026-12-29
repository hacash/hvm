//! Read VM context via NTENV.

use field::Address;
use vmwire::rt::{itr_err_code, ItrErrCode, NativeEnv, Value, VmrtRes};

/// The context-address read (Edit/View only; `Pure`
/// raises `InstDisabled`).
pub fn call_ntenv(
    exec: crate::rt::ExecCtx,
    context_addr: &Address,
    idx: u8,
) -> VmrtRes<(Value, i64)> {
    if exec.effect == vmwire::rt::EffectMode::Pure {
        return itr_err_code!(ItrErrCode::InstDisabled);
    }
    let env = NativeEnv::try_from_u8(idx)?;
    let r = match env {
        NativeEnv::context_address => Value::Address(*context_addr),
        NativeEnv::Null => unreachable!(),
    };
    Ok((r, env.gas_of()))
}

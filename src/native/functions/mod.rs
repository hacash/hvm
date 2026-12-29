//! Dispatch NTFUNC by argument representation, either raw bytes or packed values.

mod arguments;
mod ascii;
mod assets;
mod crypto;
mod decimal;
mod flat_kv;
mod gas;
mod merkle;

mod wire;

mod concat;
mod packed;
pub use concat::call_ntfunc;
pub use packed::call_ntfunc_packed;

use vmwire::rt::error::{ItrErr, ItrErrCode};
fn itr_unpack(msg: &str) -> ItrErr {
    ItrErr(ItrErrCode::NativeFuncError, msg.to_owned())
}

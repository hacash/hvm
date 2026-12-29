//! CALL_ONLY implementation. The data types and ABI stay in vmwire.
mod balances;
mod diamonds;
mod environment;
mod siblings;
pub use balances::*;
use base::ActOut;
pub use diamonds::*;
pub use environment::*;
pub use siblings::*;
use sys::Ret;
use vmwire::envfunc::*;

fn out<T: field::Encode>(action: &T, ret: Vec<u8>) -> Ret<ActOut> {
    Ok(ActOut {
        gas: field::Encode::size(action) as u32,
        ret,
        op: None,
    })
}

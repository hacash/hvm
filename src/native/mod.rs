//! Native entry points. NTFUNC computes values, NTENV reads context and NTCTL updates VM-local state.

mod control;
mod environment;
mod functions;

pub use control::*;
pub use environment::call_ntenv;
pub use functions::{call_ntfunc, call_ntfunc_packed};

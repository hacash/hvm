//! VmIR is the closed, serializable instance of the shared IR tree.
//! Language frontends can add their own expressions through `IR<X>::Ext`.
//! Executable bytecode generation belongs to hvm-codegen.

// The IR builders return a fault wrapped in `Err`, ready for early return.
macro_rules! errf {
    ($($v:expr),+) => {
        Err(sys::Error::fault(format!($($v),+)))
    };
}

mod block;
mod build;
mod codec;
mod construct;
mod literal;
mod node;
mod parameterized;
mod parse;
mod position;

pub use block::{IRNodeArray, IRNodeBytecodes};
pub use build::{verify_ir_bytecode_stream_fragment, verify_ir_runtime_safe_bytecodes};
pub use construct::*;
pub use literal::*;
pub use node::*;
pub use parameterized::*;
pub use parse::{
    parse_ir_block, parse_ir_body, parse_ir_list, parse_ir_node_one, validate_irlist_stack_tail,
};

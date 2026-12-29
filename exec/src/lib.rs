//! Host-independent bytecode state and local instruction semantics.
use rt::{itr_err_code, Bytecode, ItrErrCode, SpaceCap, Value, VmrtErr};
pub use vmwire::rt;
pub mod finance;
pub mod math;
mod work;
pub use work::Work;
mod prices;
pub use prices::Prices;
mod comparison;
pub use comparison::value_compare_fee;

/// A service needed by the decoded instruction. Only the HVM driver is
/// responsible for authorizing the operation and settling its cost.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum HostKind {
    Action,
    UserCall,
    Native,
    Volatile,
    Log,
    Status,
    Storage,
}

/// Call after checked decoding. Reserved bytes and IR are never host sites.
#[inline]
pub fn host_kind(op: Bytecode) -> Option<HostKind> {
    use Bytecode::*;
    Some(match op {
        ACTION | ACTVIEW | ACTENV => HostKind::Action,
        CODE_CALL | CALL | CALLEXT | CALLEXTVIEW | CALLUSEVIEW | CALLUSEPURE | CALLTHIS
        | CALLSELF | CALLSUPER | CALLSELFVIEW | CALLSELFPURE => HostKind::UserCall,
        NTENV | NTCTL | NTFUNC => HostKind::Native,
        GPUT | GGET | MPUT | MGET | MONCE | MTAKE | MPATCH => HostKind::Volatile,
        LOG1 | LOG2 | LOG3 | LOG4 => HostKind::Log,
        SPUT | SGET => HostKind::Status,
        SSTAT | SLOAD | SPATCH | SEDIT | SDEL | SNEW | SRECV | SRENT => HostKind::Storage,
        _ => return None,
    })
}

#[inline]
pub fn is_host(op: Bytecode) -> bool {
    host_kind(op).is_some()
}

pub fn check_container_cap(value: &Value, cap: &SpaceCap) -> VmrtErr {
    use Value::*;
    match value {
        Tuple(tuple) => {
            if tuple.len() > cap.tuple_length {
                return itr_err_code!(ItrErrCode::OutOfCompoLen);
            }
            for item in tuple.as_slice() {
                check_container_cap(item, cap)?;
            }
            Ok(())
        }
        Compo(compo) => {
            if compo.len()? > cap.compo_length {
                return itr_err_code!(ItrErrCode::OutOfCompoLen);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(feature = "builtin")]
mod builtin;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrapKind {
    Require,
    Throw,
    Abort,
    Assert,
}

pub type Trap = (TrapKind, Option<Value>);

pub struct LocalCost {
    compute: i64,
    resource: i64,
}

impl LocalCost {
    pub fn into_parts(self) -> (i64, i64) {
        (self.compute, self.resource)
    }
    fn new(compute: i64) -> Self {
        Self {
            compute,
            resource: 0,
        }
    }
    pub fn compute(&mut self, n: i64) {
        self.compute = self.compute.wrapping_add(n);
    }
    pub fn resource(&mut self, n: i64) {
        self.resource = self.resource.wrapping_add(n);
    }
}

mod run;
#[cfg(feature = "builtin")]
pub use builtin::Builtin;
pub use run::{Executor, Poll, Rules, Run, Stop};

//! HVM receipt schemas. Independent of execution, state, and the node API.
use crate::rt::{ItrErr, ItrErrCode::LogError, Value, VmrtRes};
use field::{Address, Decode, Encode};
use sys::Ret;

pub const NAMESPACE: u16 = 4;
pub const LOG_CODE: u16 = 1;
pub const MAIN_CALL_RETURN_CODE: u16 = 2;
pub const VERSION: u8 = 1;
pub const LOG_TOPIC: &str = "vm.log";

#[cfg(feature = "actions")]
pub const LOG: base::receipt::EventKind =
    base::receipt::EventKind::new(NAMESPACE, LOG_CODE, VERSION);
#[cfg(feature = "actions")]
pub const MAIN_CALL_RETURN: base::receipt::EventKind =
    base::receipt::EventKind::new(NAMESPACE, MAIN_CALL_RETURN_CODE, VERSION);

// Value::encode assumes a scalar whose byte length fits the field. Make
// those requirements explicit even for offline callers with no VM caps.
fn check_scalar(value: &Value) -> VmrtRes<()> {
    value.check_scalar()?;
    if matches!(value,Value::Bytes(bytes) if bytes.len()>=usize::from(u16::MAX)) {
        return Err(ItrErr::new(LogError, "receipt scalar exceeds field length"));
    }
    Ok(())
}

pub fn encode_return(value: &Value) -> VmrtRes<Vec<u8>> {
    check_scalar(value)?;
    Ok(value.encode())
}

#[cfg(feature = "actions")]
pub fn return_record(value: &Value) -> VmrtRes<base::receipt::Record> {
    Ok(base::receipt::Record {
        kind: MAIN_CALL_RETURN,
        data: encode_return(value)?,
    })
}

/// Successful main entries return a single scalar encoded by the VM.
pub fn decode_return(data: &[u8], ctx: chain_policy::DecodeContext) -> Ret<Value> {
    let value: Value =
        field::decode_exact(data, ctx, |_, _| sys::errf!("trailing maincall result"))?;
    check_scalar(&value).map_err(sys::Error::from)?;
    Ok(value)
}

/// Decoded scalar VM log. Complex debug data is emitted separately as text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmLog {
    pub addr: Address,
    pub topic0: Value,
    pub topic1: Value,
    pub topic2: Value,
    pub topic3: Value,
    pub data: Value,
}

impl VmLog {
    pub fn from_bytes(buf: &[u8], ctx: chain_policy::DecodeContext) -> VmrtRes<Self> {
        let (log, used) =
            Self::decode(buf, ctx).map_err(|e| ItrErr::new(LogError, &e.to_string()))?;
        if used != buf.len() {
            return Err(ItrErr::new(LogError, "trailing VM log data"));
        }
        Ok(log)
    }

    pub fn new(addr: Address, items: Vec<Value>) -> VmrtRes<Self> {
        Self::from_operands(addr, items.into_iter())
    }

    /// Move a LOG instruction's operands directly from the stack, topics first.
    pub fn from_operands(
        addr: Address,
        mut items: impl ExactSizeIterator<Item = Value> + DoubleEndedIterator,
    ) -> VmrtRes<Self> {
        if !(2..=5).contains(&items.len()) {
            return Err(ItrErr::new(
                LogError,
                if items.len() < 2 {
                    "argv num must be at least 2"
                } else {
                    "argv num must be at most 5"
                },
            ));
        }
        let data = items.next_back().expect("length checked");
        let mut topics = [const { Value::Nil }; 4];
        for (slot, value) in topics.iter_mut().zip(items) {
            check_scalar(&value)?;
            *slot = value;
        }
        check_scalar(&data)?;
        let [topic0, topic1, topic2, topic3] = topics;
        Ok(Self {
            addr,
            topic0,
            topic1,
            topic2,
            topic3,
            data,
        })
    }
}

impl Encode for VmLog {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.addr.encode_to(out);
        for v in [
            &self.topic0,
            &self.topic1,
            &self.topic2,
            &self.topic3,
            &self.data,
        ] {
            v.encode_to(out);
        }
    }
    fn size(&self) -> usize {
        self.addr.size()
            + self.topic0.size()
            + self.topic1.size()
            + self.topic2.size()
            + self.topic3.size()
            + self.data.size()
    }
}
impl Decode<chain_policy::DecodeContext<'_>> for VmLog {
    fn validate(&self, ctx: chain_policy::DecodeContext) -> sys::Ret<()> {
        self.addr.validate(ctx)?;
        for value in [
            &self.topic0,
            &self.topic1,
            &self.topic2,
            &self.topic3,
            &self.data,
        ] {
            check_scalar(value).map_err(sys::Error::from)?;
            value.validate(ctx)?;
        }
        Ok(())
    }
    fn decode(buf: &[u8], ctx: chain_policy::DecodeContext) -> Ret<(Self, usize)> {
        let mut reader = field::Reader::new(buf, ctx);
        let log = Self {
            addr: reader.read()?,
            topic0: reader.read()?,
            topic1: reader.read()?,
            topic2: reader.read()?,
            topic3: reader.read()?,
            data: reader.read()?,
        };
        log.validate(ctx)?;
        Ok((log, reader.used()))
    }
}

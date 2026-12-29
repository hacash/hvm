//! Code packaging types, ported from `old/vm/src/rt/code.rs` +
//! `old/vm/src/rt/code_stuff.rs`. The `CodeStuff` wire record is part of
//! `ContractSto`, so its byte layout and the `conf` byte grammar are
//! consensus wire.

use field::{BytesW2, Uint1};
use sys::{codes, errc, Ret};

use super::error::{ItrErr, ItrErrCode};

/// Code engine selector (old `CodeType`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CodeType {
    #[default]
    Bytecode = 0,
    IRNode = 1,
    RV64IM = 2,
}

impl CodeType {
    /// 3-bit code type selector (supports up to 8 bytecode/VM engines).
    pub const TYPE_MASK: u8 = 0b0000_0111;

    pub fn try_from_u8(n: u8) -> Ret<Self> {
        match n & Self::TYPE_MASK {
            0 => Ok(CodeType::Bytecode),
            1 => Ok(CodeType::IRNode),
            2 => Ok(CodeType::RV64IM),
            other => Err(errc(
                codes::INVALID_FORMAT,
                format!("code type {} not found", other),
            )),
        }
    }

    pub fn parse(n: u8) -> Ret<Self> {
        Self::try_from_u8(n & Self::TYPE_MASK)
    }

    pub const fn is_hvm(self) -> bool {
        matches!(self, CodeType::Bytecode | CodeType::IRNode)
    }
}

/// Validated `conf` byte: low 3 bits name the engine, high 5 bits reserved
/// and must be zero (old `CodeConf`).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct CodeConf(u8);

impl CodeConf {
    pub const RESERVED_MASK: u8 = 0b1111_1000;

    pub fn parse(raw: u8) -> Result<Self, ItrErr> {
        if raw & Self::RESERVED_MASK != 0 {
            return Err(ItrErr::code(ItrErrCode::CodeTypeError));
        }
        CodeType::try_from_u8(raw).map_err(|_| ItrErr::code(ItrErrCode::CodeTypeError))?;
        Ok(Self(raw))
    }

    pub const fn from_type(code_type: CodeType) -> Self {
        Self(code_type as u8)
    }

    pub const fn raw(self) -> u8 {
        self.0
    }

    pub fn code_type(self) -> CodeType {
        CodeType::try_from_u8(self.0 & CodeType::TYPE_MASK)
            .expect("CodeConf parse validated the type")
    }
}

/// Per-function code payload on the wire (part of `ContractSto` /
/// `ContractEdit` records).
#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct CodeStuff {
    pub conf: Uint1,
    pub data: BytesW2,
}

impl CodeStuff {
    pub fn parse_conf(&self) -> Result<CodeConf, ItrErr> {
        CodeConf::parse(self.conf.uint())
    }
}

/// Unpacked code package (old `CodePkg`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodePkg {
    pub conf: u8,
    pub data: Vec<u8>,
}

impl CodePkg {
    pub fn code_conf(&self) -> Result<CodeConf, ItrErr> {
        CodeConf::parse(self.conf)
    }

    pub fn code_type(&self) -> Result<CodeType, ItrErr> {
        Ok(self.code_conf()?.code_type())
    }
}

impl TryFrom<&CodeStuff> for CodePkg {
    type Error = ItrErr;

    fn try_from(src: &CodeStuff) -> Result<Self, Self::Error> {
        let conf = src.parse_conf()?.raw();
        Ok(Self {
            conf,
            data: src.data.to_vec(),
        })
    }
}

impl TryFrom<CodeStuff> for CodePkg {
    type Error = ItrErr;

    fn try_from(src: CodeStuff) -> Result<Self, Self::Error> {
        let conf = src.parse_conf()?.raw();
        Ok(Self {
            conf,
            data: src.data.into_vec(),
        })
    }
}

impl TryFrom<&CodePkg> for CodeStuff {
    type Error = ItrErr;

    fn try_from(src: &CodePkg) -> Result<Self, Self::Error> {
        let conf = CodeConf::parse(src.conf)?;
        Ok(Self {
            conf: Uint1::from(conf.raw()),
            data: BytesW2::from(src.data.clone())
                .map_err(|_| ItrErr::code(ItrErrCode::CastParamFail))?,
        })
    }
}

impl TryFrom<CodePkg> for CodeStuff {
    type Error = ItrErr;

    fn try_from(src: CodePkg) -> Result<Self, Self::Error> {
        let conf = CodeConf::parse(src.conf)?;
        Ok(Self {
            conf: Uint1::from(conf.raw()),
            data: BytesW2::from(src.data).map_err(|_| ItrErr::code(ItrErrCode::CastParamFail))?,
        })
    }
}

/// A validated code segment view (old `ByteView`): byte slice with offset
/// and limit into a shared buffer.
#[derive(Debug, Clone, Default)]
pub struct ByteView {
    bytes: std::sync::Arc<[u8]>,
    offset: usize,
    limit: usize,
}

impl ByteView {
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        let limit = bytes.len();
        Self {
            bytes: bytes.into(),
            offset: 0,
            limit,
        }
    }

    pub fn from_arc(bytes: std::sync::Arc<[u8]>) -> Self {
        let limit = bytes.len();
        Self {
            bytes,
            offset: 0,
            limit,
        }
    }

    pub fn len(&self) -> usize {
        self.limit - self.offset
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[self.offset..self.limit]
    }

    pub fn slice(&self, offset: usize, limit: usize) -> Result<Self, ItrErr> {
        if offset > limit || limit > self.len() {
            return Err(ItrErr::code(ItrErrCode::CodeOverflow));
        }
        Ok(Self {
            bytes: self.bytes.clone(),
            offset: self.offset + offset,
            limit: self.offset + limit,
        })
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.as_slice().to_vec()
    }
}

impl AsRef<[u8]> for ByteView {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

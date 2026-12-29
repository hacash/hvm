//! Stable VM runtime error codes. Retired numbers must never be reused.
//!
//! Code 0 marks failures without an instruction code. The current domains
//! use 300..900. Earlier one-byte codes are reserved. The
//! execution boundary defines a few shared constants for classification.
//! Only ActCallRevert is a revert. Both state backend failures are fatal.

use sys::{Error, ErrorKind};

/// Stable wire origin for interpreter diagnostics.
pub const VM_OTHER: u8 = 5;

pub fn from_itr(code: u16, origin: u8, msg: impl Into<String>) -> Error {
    let kind = if code == ItrErrCode::ActCallRevert.sys_code() {
        ErrorKind::Revert
    } else {
        ErrorKind::Fault
    };
    sys::diagnostic::from_parts(kind, code, origin, msg)
}

pub fn to_itr_code(error: &Error) -> ItrErrCode {
    if error.is_revert() {
        ItrErrCode::ActCallRevert
    } else if error.is_fatal()
        && (error.code == sys::storage_code::STATE_DECODE_FAILED
            || error.origin == sys::origin::STORAGE_DECODE)
    {
        ItrErrCode::StateDecodeFailed
    } else if error.is_fatal() {
        ItrErrCode::StateReadFailed
    } else {
        ItrErrCode::ActCallError
    }
}

/// Numeric values cross the VM boundary and are recorded by diagnostic consumers.
#[repr(u16)]
#[derive(Default, Debug, PartialEq, Eq, Clone, Copy)]
#[allow(non_camel_case_types)]
pub enum ItrErrCode {
    // Contract identity, metadata and deployment.
    ContractError = 301,
    NotFindContract = 302,
    AbstTypeError = 303,
    CodeTypeError = 304,
    InheritError = 305,
    LibraryError = 306,
    CompileError = 307,
    ContractAddrErr = 308,
    ContractUpgradeErr = 309,

    // Bytecode, jumps and IR.
    CodeError = 351,
    CodeTooLong = 352,
    CodeOverflow = 353,
    CodeEmpty = 354,
    CodeNotWithEnd = 355,
    JumpOverflow = 356,
    JumpInDataSeg = 357,
    IRNodeOverDepth = 358,

    // Instruction validation.
    InstInvalid = 361,
    InstDisabled = 362,
    ActDisabled = 363,
    InstNeverTouch = 364,
    InstParamsErr = 365,

    // Execution limits.
    OutOfGas = 401,
    OutOfStack = 402,
    OutOfLocal = 403,
    OutOfHeap = 404,
    OutOfMemory = 405,
    OutOfGlobal = 406,
    OutOfCallDepth = 407,
    OutOfLoadContract = 408,
    OutOfValueSize = 409,
    OutOfCompoLen = 410,
    OutOfLogSize = 411,
    ExecutionDeadline = 412,

    // Metering, memory and logs.
    GasError = 421,
    StackError = 422,
    LocalError = 423,
    HeapError = 424,
    MemoryError = 425,
    GlobalError = 426,
    LogError = 427,
    MemoryKeyExists = 428,

    // Function calls and permissions.
    CallNotExist = 451,
    CallLibIdxOverflow = 452,
    CallInvalid = 453,
    CallExitInvalid = 454,
    CallInAbst = 455,
    CallOtherInMain = 456,
    CallLocInView = 457,
    CallInPure = 458,
    CallOtherInP2sh = 459,
    CallNoReturn = 460,
    CallNotExternal = 461,
    CallArgvTypeFail = 462,

    // Value conversions.
    CastFail = 501,
    CastParamFail = 502,
    CastBeKeyFail = 503,
    CastBeUintFail = 504,
    CastBeBytesFail = 505,
    CastBeValueFail = 506,
    CastBeFnArgvFail = 507,
    CastBeCallDataFail = 508,
    CastBeFnRetvFail = 509,

    // Compound values.
    CompoOpInvalid = 511,
    CompoOpOverflow = 512,
    CompoToSerialize = 513,
    CompoOpNotMatch = 514,
    CompoPackError = 515,
    CompoNoFindItem = 516,

    // Scalar operations.
    Arithmetic = 521,
    BytesHandle = 522,
    ItemNoSize = 523,

    // Contract storage.
    StorageError = 551,
    StorageKeyInvalid = 552,
    StorageKeyNotFind = 553,
    StorageExpired = 554,
    StorageNotExpired = 555,
    StoragePeriodErr = 556,
    StorageValSizeErr = 557,
    StorageRestoreNotMatch = 558,
    StorageNotActive = 559,
    StorageKeyExists = 560,
    StorageNilNotAllowed = 561,
    StoragePatchExpected = 562,
    StoragePatchInvalid = 563,

    // Fatal state backend errors.
    StateReadFailed = sys::storage_code::STATE_READ_FAILED,
    StateDecodeFailed = sys::storage_code::STATE_DECODE_FAILED,

    // Native functions and host actions.
    NativeFuncError = 601,
    NativeEnvError = 602,
    NativeCtlError = 603,
    ActCallError = 604,
    ActCallRevert = 605,

    // Guest exits and deferred execution.
    UserAbort = 651,
    ThrowAbort = 652,
    DeferredError = 653,

    // Intent lifecycle, data and access.
    IntentNotEditable = 701,
    IntentBadPairs = 702,
    IntentDuplicateKey = 703,
    IntentAlreadyOpen = 704,
    IntentNotOpen = 705,
    IntentMissingKey = 706,
    IntentPureDenied = 707,
    IntentContractRequired = 708,
    IntentUnbound = 709,
    IntentInvalidHandle = 710,
    IntentNotFound = 711,
    IntentNotOwner = 712,
    IntentAmbiguousKind = 713,
    IntentBindDepth = 714,
    IntentEmptyStack = 715,
    IntentEmptyKind = 716,
    IntentCreationLimit = 717,
    IntentKeyLimit = 718,
    IntentSizeLimit = 719,
    IntentBadKey = 720,
    IntentBadValue = 721,
    IntentKeyExists = 722,
    IntentValueMismatch = 723,
    IntentExpectedBytes = 724,
    IntentExpectedUint = 725,
    IntentInvalidArity = 726,
    IntentExpectedList = 727,
    IntentOverflow = 728,
    IntentUnderflow = 729,
    IntentPageLimit = 730,
    IntentPageCursor = 731,
    IntentAllocationFailed = 732,

    // RV64 execution.
    CalcTrap = 801,
    CalcEngineMismatch = 802,

    #[default]
    NeverError = u16::MAX,
}

impl ItrErrCode {
    /// Execution boundaries carry the full code, including nested host failures.
    pub const fn sys_code(self) -> u16 {
        self as u16
    }
}

/// Old VM runtime error: code + message, mirroring `old/vm` `ItrErr`.
#[derive(Debug)]
pub struct ItrErr(pub ItrErrCode, pub String);

impl std::fmt::Display for ItrErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}({}): {}", self.0, self.0.sys_code(), self.1)
    }
}

impl ItrErr {
    pub fn new(n: ItrErrCode, tip: &str) -> ItrErr {
        ItrErr(n, tip.to_owned())
    }

    pub fn code(n: ItrErrCode) -> ItrErr {
        ItrErr(n, String::new())
    }
}

impl From<ItrErr> for Error {
    fn from(e: ItrErr) -> Error {
        let origin = match e.0 {
            ItrErrCode::StateReadFailed => sys::origin::STORAGE_READ,
            ItrErrCode::StateDecodeFailed => sys::origin::STORAGE_DECODE,
            _ => VM_OTHER,
        };
        from_itr(e.0.sys_code(), origin, format!("{e:?}"))
    }
}

/// Old VM runtime result.
pub type VmrtRes<T> = Result<T, ItrErr>;
/// Old VM runtime unit result.
pub type VmrtErr = Result<(), ItrErr>;

/// `itr_err_code!` port: an error with no message body.
#[macro_export]
macro_rules! itr_err_code {
    ($code: expr) => {
        Err($crate::rt::ItrErr($code, String::new()))
    };
}

/// `itr_err_fmt!` port: a formatted message body.
#[macro_export]
macro_rules! itr_err_fmt {
    ($code: expr, $($v: expr),+) => {
        Err($crate::rt::ItrErr::new($code, &format!($($v),+)))
    };
}

pub use itr_err_code;
pub use itr_err_fmt;

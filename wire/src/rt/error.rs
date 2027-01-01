//! Stable VM runtime error codes. Retired numbers must never be reused.
//!
//! Code 0 means no instruction code. Only 1 denotes a catchable rejection.
//! VM faults use 101..=999, independently of compact RV64 guest exits.
//! Retired: 301..=309, 351..=358, 361..=365, 451..=462, 605 and 65535.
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
    /// Catchable business rejection across the VM boundary.
    ActCallRevert = 1,

    // Contract identity, metadata and deployment.
    ContractError = 101,
    NotFindContract = 102,
    AbstTypeError = 103,
    CodeTypeError = 104,
    InheritError = 105,
    LibraryError = 106,
    CompileError = 107,
    ContractAddrErr = 108,
    ContractUpgradeErr = 109,

    // Bytecode, jumps and IR.
    CodeError = 201,
    CodeTooLong = 202,
    CodeOverflow = 203,
    CodeEmpty = 204,
    CodeNotWithEnd = 205,
    JumpOverflow = 206,
    JumpInDataSeg = 207,
    IRNodeOverDepth = 208,

    // Instruction validation.
    InstInvalid = 221,
    InstDisabled = 222,
    ActDisabled = 223,
    InstNeverTouch = 224,
    InstParamsErr = 225,

    // Function calls and permissions.
    CallNotExist = 321,
    CallLibIdxOverflow = 322,
    CallInvalid = 323,
    CallExitInvalid = 324,
    CallInAbst = 325,
    CallOtherInMain = 326,
    CallLocInView = 327,
    CallInPure = 328,
    CallOtherInP2sh = 329,
    CallNoReturn = 330,
    CallNotExternal = 331,
    CallArgvTypeFail = 332,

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
    NeverError = 999,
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

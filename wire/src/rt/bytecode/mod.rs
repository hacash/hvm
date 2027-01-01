//! The old-VM bytecode table, ported verbatim from `old/vm/src/rt/bytecode.rs`.
//!
//! Variant names and opcode bytes are consensus wire naming: mainnet deployed
//! code (the nine P2SH lockboxes at heights 768358..784301 pinned in the old
//! tree's tests) was validated by the live network under exactly this map.
//! Reserved slots stay invalid; renaming or renumbering anything here forks
//! mainnet replay.

mod decode;
#[macro_use]
mod metadata;
pub use decode::{decode_instruction, instructions, DecodeError, Instruction};

/// One bytecode with its metadata (param bytes, stack input/output, mnemonic).
#[derive(Default, Debug, Copy, Clone)]
pub struct BytecodeMetadata {
    pub valid: bool,
    pub param: u8,
    pub input: u8,
    pub output: u8,
    pub intro: &'static str,
}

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

/// Interpreter destination. Host services are implemented outside vmwire.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ExecClass {
    Reserved,
    Host(HostKind),
    Values,
    Stack,
    Bytes,
    ContainerCreate,
    ContainerRead,
    ContainerEdit,
    Locals,
    Heap,
    Logic,
    Arithmetic,
    Control,
    IrOnly,
}

/// Standard nodes use the fixed parameter width and stack input count.
/// Special forms need additional decoding or operand-position rules.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum IrForm {
    Reserved,
    Standard,
    Buffer,
    Finance,
    RawOnly,
    StackValue,
    Pop,
    ListTail,
    Bytecodes,
    Array,
    Branch,
    While,
    LoopControl,
    Leave,
}

/// Operand stack window on successful execution. Fixed effects describe
/// required input and replacement sizes, including values read in place.
/// Counts from immediate bytes or the stack are resolved by `StackShape::step`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum StackEffect {
    Fixed { input: u8, output: u8 },
    DupN,
    PopN,
    Roll,
    Reverse,
    Join,
    Pack,
    IrOnly,
    Reserved,
}

// A bare slot is reserved. Live slots specify fixed parameter bytes, stack
// inputs and outputs (historical), mnemonic, execution class and IR form.
// Runtime stack effects default to those fixed counts. A final column
// overrides them for hidden reads and dynamic arity. The arrow names the
// in-memory payload. RawOnly nodes encode inside IRBYTECODE. IRBYTECODE and
// IRLEAVE use dedicated payloads with context-dependent encodings.
define_bytecodes! {
    // row 0: protocol-family window, opcode == action family byte
    #[default]
    ACTION         = 0x00: 1,   1,   0, action,                 Host(Action),     Standard      => Param1Single<X>;
    ____________01 = 0x01;
    ____________02 = 0x02;
    ____________03 = 0x03;
    ____________04 = 0x04;
    ____________05 = 0x05;
    ACTVIEW        = 0x06: 1,   1,   1, actview,                Host(Action),     Standard      => Param1Single<X>;
    ACTENV         = 0x07: 1,   0,   1, actenv,                 Host(Action),     Standard      => Param1;
    NTENV          = 0x08: 1,   0,   1, native_env,             Host(Native),     Standard      => Param1;
    NTCTL          = 0x09: 1,   1,   1, native_ctl,             Host(Native),     Standard      => Param1Single<X>;
    NTFUNC         = 0x0a: 1,   1,   1, native_func,            Host(Native),     Standard      => Param1Single<X>;
    ____________0b = 0x0b;
    ____________0c = 0x0c;
    ____________0d = 0x0d;
    ____________0e = 0x0e;
    ____________0f = 0x0f;

    // row 1: code-call family (0x12..=0x1c)
    ____________10 = 0x10;
    ____________11 = 0x11; // permanently retired, stays invalid forever
    CODE_CALL      = 0x12: 5,   1,   0, code_call,              Host(UserCall),   Standard      => ParamsSingle<X>;
    CALL           = 0x13: 6,   1,   1, call,                   Host(UserCall),   Standard      => ParamsSingle<X>;
    CALLEXT        = 0x14: 5,   1,   1, callext,                Host(UserCall),   Standard      => ParamsSingle<X>;
    CALLEXTVIEW    = 0x15: 5,   1,   1, callextview,            Host(UserCall),   Standard      => ParamsSingle<X>;
    CALLUSEVIEW    = 0x16: 5,   1,   1, calluseview,            Host(UserCall),   Standard      => ParamsSingle<X>;
    CALLUSEPURE    = 0x17: 5,   1,   1, callusepure,            Host(UserCall),   Standard      => ParamsSingle<X>;
    CALLTHIS       = 0x18: 4,   1,   1, callthis,               Host(UserCall),   Standard      => ParamsSingle<X>;
    CALLSELF       = 0x19: 4,   1,   1, callself,               Host(UserCall),   Standard      => ParamsSingle<X>;
    CALLSUPER      = 0x1a: 4,   1,   1, callsuper,              Host(UserCall),   Standard      => ParamsSingle<X>;
    CALLSELFVIEW   = 0x1b: 4,   1,   1, callselfview,           Host(UserCall),   Standard      => ParamsSingle<X>;
    CALLSELFPURE   = 0x1c: 4,   1,   1, callselfpure,           Host(UserCall),   Standard      => ParamsSingle<X>;
    ____________1d = 0x1d;
    ____________1e = 0x1e;
    ____________1f = 0x1f;

    // row 2: push immediates
    PU8            = 0x20: 1,   0,   1, push_u8,                Values,           Standard      => Param1;
    PU16           = 0x21: 2,   0,   1, push_u16,               Values,           Standard      => Param2;
    PBUF           = 0x22: 1,   0,   1, push_buf,               Values,           Buffer        => Params;
    PBUFL          = 0x23: 2,   0,   1, push_buf_long,          Values,           Buffer        => Params;
    P0             = 0x24: 0,   0,   1, push_0,                 Values,           Standard      => Leaf;
    P1             = 0x25: 0,   0,   1, push_1,                 Values,           Standard      => Leaf;
    P2             = 0x26: 0,   0,   1, push_2,                 Values,           Standard      => Leaf;
    P3             = 0x27: 0,   0,   1, push_3,                 Values,           Standard      => Leaf;
    PNIL           = 0x28: 0,   0,   1, push_nil,               Values,           Standard      => Leaf;
    PNBUF          = 0x29: 0,   0,   1, push_empty_buf,         Values,           Standard      => Leaf;
    PTRUE          = 0x2a: 0,   0,   1, push_true,              Values,           Standard      => Leaf;
    PFALSE         = 0x2b: 0,   0,   1, push_false,             Values,           Standard      => Leaf;
    ____________2c = 0x2c;
    ____________2d = 0x2d;
    ____________2e = 0x2e;
    ____________2f = 0x2f;

    // row 3: cast 0x30-0x37 / type 0x38-0x3C
    CU8            = 0x30: 0,   1,   1, cast_u8,                Values,           Standard      => Single<X>;
    CU16           = 0x31: 0,   1,   1, cast_u16,               Values,           Standard      => Single<X>;
    CU32           = 0x32: 0,   1,   1, cast_u32,               Values,           Standard      => Single<X>;
    CU64           = 0x33: 0,   1,   1, cast_u64,               Values,           Standard      => Single<X>;
    CU128          = 0x34: 0,   1,   1, cast_u128,              Values,           Standard      => Single<X>;
    ____________35 = 0x35;
    CBYTES         = 0x36: 0,   1,   1, cast_bytes,             Values,           Standard      => Single<X>;
    CTO            = 0x37: 1,   1,   1, cast_to,                Values,           Standard      => Param1Single<X>;
    TNIL           = 0x38: 0,   1,   1, type_is_nil,            Values,           Standard      => Single<X>;
    TLIST          = 0x39: 0,   1,   1, type_is_list,           Values,           Standard      => Single<X>;
    TMAP           = 0x3a: 0,   1,   1, type_is_map,            Values,           Standard      => Single<X>;
    TIS            = 0x3b: 1,   1,   1, type_is,                Values,           Standard      => Param1Single<X>;
    TID            = 0x3c: 0,   1,   1, type_id,                Values,           Standard      => Single<X>;
    ____________3d = 0x3d;
    ____________3e = 0x3e;
    ____________3f = 0x3f;

    // row 4: stack 0x40-0x47 / bytes+buffer 0x48-0x4F
    DUP            = 0x40: 0,   0,   1, dup,                    Stack,            RawOnly, Fixed(1, 2) => Leaf;
    DUPN           = 0x41: 1,   0, 255, dup_n,                  Stack,            RawOnly, DupN  => Param1;
    POP            = 0x42: 0, 255,   0, pop,                    Stack,            Pop, Fixed(1, 0) => Leaf;
    POPN           = 0x43: 1, 255,   0, pop_n,                  Stack,            RawOnly, PopN  => Param1;
    ROLL0          = 0x44: 0,   0,   1, roll_0,                 Stack,            StackValue, Fixed(1, 1) => Leaf;
    ROLL           = 0x45: 1,   0,   1, roll,                   Stack,            Standard, Roll => Param1;
    SWAP           = 0x46: 0,   2,   2, swap,                   Stack,            RawOnly        => Leaf;
    REV            = 0x47: 1, 255, 255, reverse,                Stack,            RawOnly, Reverse => Param1;
    CAT            = 0x48: 0,   2,   1, concat,                 Bytes,            Standard      => Double<X>;
    JOIN           = 0x49: 1, 255,   1, join,                   Bytes,            RawOnly, Join  => Param1;
    BYTE           = 0x4a: 0,   2,   1, byte,                   Bytes,            Standard      => Double<X>;
    CUT            = 0x4b: 0,   3,   1, buf_cut,                Bytes,            Standard      => Triple<X>;
    LEFT           = 0x4c: 1,   1,   1, buf_left,               Bytes,            Standard      => Param1Single<X>;
    RIGHT          = 0x4d: 1,   1,   1, buf_right,              Bytes,            Standard      => Param1Single<X>;
    LDROP          = 0x4e: 1,   1,   1, buf_left_drop,          Bytes,            Standard      => Param1Single<X>;
    RDROP          = 0x4f: 1,   1,   1, buf_right_drop,         Bytes,            Standard      => Param1Single<X>;

    // row 5: overflow 0x50-0x51 / bytes write 0x52 / compo 0x58-0x5F
    SIZE           = 0x50: 0,   1,   1, size,                   Bytes,            Standard      => Single<X>;
    CHOOSE         = 0x51: 0,   3,   1, choose,                 Stack,            Standard      => Triple<X>;
    BUFSET         = 0x52: 0,   3,   1, buf_set,                Bytes,            Standard      => Triple<X>;
    ____________53 = 0x53;
    ____________54 = 0x54;
    ____________55 = 0x55;
    ____________56 = 0x56;
    ____________57 = 0x57;
    NEWLIST        = 0x58: 0,   0,   1, new_list,               ContainerCreate,  Standard      => Leaf;
    NEWMAP         = 0x59: 0,   0,   1, new_map,                ContainerCreate,  Standard      => Leaf;
    PACKLIST       = 0x5a: 0, 255,   1, pack_list,              ContainerCreate,  ListTail, Pack => Leaf;
    PACKMAP        = 0x5b: 0, 255,   1, pack_map,               ContainerCreate,  ListTail, Pack => Leaf;
    INSERT         = 0x5c: 0,   3,   1, insert,                 ContainerEdit,    Standard      => Triple<X>;
    REMOVE         = 0x5d: 0,   2,   1, remove,                 ContainerEdit,    Standard      => Double<X>;
    CLEAR          = 0x5e: 0,   1,   1, clear,                  ContainerEdit,    Standard      => Single<X>;
    MERGE          = 0x5f: 0,   2,   1, merge,                  ContainerEdit,    Standard      => Double<X>;

    // row 6: compo read / transform
    LENGTH         = 0x60: 0,   1,   1, length,                 ContainerRead,    Standard      => Single<X>;
    HASKEY         = 0x61: 0,   2,   1, has_key,                ContainerRead,    Standard      => Double<X>;
    ITEMGET        = 0x62: 0,   2,   1, item_get,               ContainerRead,    Standard      => Double<X>;
    KEYS           = 0x63: 0,   1,   1, keys,                   ContainerRead,    Standard      => Single<X>;
    VALUES         = 0x64: 0,   1,   1, values,                 ContainerRead,    Standard      => Single<X>;
    TAKEFIRST      = 0x65: 0,   1,   1, take_first,             ContainerEdit,    Standard      => Single<X>;
    TAKELAST       = 0x66: 0,   1,   1, take_last,              ContainerEdit,    Standard      => Single<X>;
    APPEND         = 0x67: 0,   2,   1, append,                 ContainerEdit,    Standard      => Double<X>;
    CLONE          = 0x68: 0,   1,   1, clone,                  ContainerCreate,  Standard      => Single<X>;
    UNPACK         = 0x69: 0,   2,   0, unpack,                 ContainerRead,    Standard      => Double<X>;
    PACKTUPLE      = 0x6a: 0, 255,   1, pack_tuple,             ContainerCreate,  ListTail, Pack => Leaf;
    TUPLE2LIST     = 0x6b: 0,   1,   1, tuple_to_list,          ContainerCreate,  Standard      => Single<X>;
    ITEMSET        = 0x6c: 0,   3,   1, item_set,               ContainerEdit,    Standard      => Triple<X>;
    ITEMCAT        = 0x6d: 0,   1,   1, item_concat,            ContainerEdit,    Standard      => Single<X>;
    ____________6e = 0x6e;
    ____________6f = 0x6f;

    // row 7: global/memory 0x70-0x76 + locals 0x79-0x7F
    GPUT           = 0x70: 0,   2,   0, global_put,             Host(Volatile),   Standard      => Double<X>;
    GGET           = 0x71: 0,   1,   1, global_get,             Host(Volatile),   Standard      => Single<X>;
    MPUT           = 0x72: 0,   2,   0, memory_put,             Host(Volatile),   Standard      => Double<X>;
    MGET           = 0x73: 0,   1,   1, memory_get,             Host(Volatile),   Standard      => Single<X>;
    MONCE          = 0x74: 0,   2,   0, memory_once,            Host(Volatile),   Standard      => Double<X>;
    MTAKE          = 0x75: 0,   1,   1, memory_take,            Host(Volatile),   Standard      => Single<X>;
    MPATCH         = 0x76: 0,   3,   1, memory_patch,           Host(Volatile),   Standard      => Triple<X>;
    ____________77 = 0x77;
    ____________78 = 0x78;
    XLG            = 0x79: 1,   1,   1, local_logic,            Locals,           Standard      => Param1Single<X>;
    XOP            = 0x7a: 1,   1,   0, local_operand,          Locals,           Standard      => Param1Single<X>;
    GET            = 0x7b: 1,   0,   1, local,                  Locals,           Standard      => Param1;
    PUT            = 0x7c: 1,   1,   0, local_put,              Locals,           Standard      => Param1Single<X>;
    GETX           = 0x7d: 0,   1,   1, local_x,                Locals,           Standard      => Single<X>;
    PUTX           = 0x7e: 0,   2,   0, local_x_put,            Locals,           Standard      => Double<X>;
    ALLOC          = 0x7f: 1,   0,   0, local_alloc,            Locals,           Standard      => Param1;

    // row 8: locals 0x80-0x83 / free 0x84-0x88 / heap 0x89-0x8F
    GET0           = 0x80: 0,   0,   1, local_0,                Locals,           Standard      => Leaf;
    GET1           = 0x81: 0,   0,   1, local_1,                Locals,           Standard      => Leaf;
    GET2           = 0x82: 0,   0,   1, local_2,                Locals,           Standard      => Leaf;
    GET3           = 0x83: 0,   0,   1, local_3,                Locals,           Standard      => Leaf;
    ____________84 = 0x84;
    ____________85 = 0x85;
    ____________86 = 0x86;
    ____________87 = 0x87;
    ____________88 = 0x88;
    HREADUL        = 0x89: 2,   0,   1, heap_read_uint_long,    Heap,             Standard      => Param2;
    HREADU         = 0x8a: 1,   0,   1, heap_read_uint,         Heap,             Standard      => Param1;
    HWRITEXL       = 0x8b: 2,   1,   0, heap_write_xl,          Heap,             Standard      => Param2Single<X>;
    HWRITEX        = 0x8c: 1,   1,   0, heap_write_x,           Heap,             Standard      => Param1Single<X>;
    HREAD          = 0x8d: 0,   2,   1, heap_read,              Heap,             Standard      => Double<X>;
    HWRITE         = 0x8e: 0,   2,   0, heap_write,             Heap,             Standard      => Double<X>;
    HGROW          = 0x8f: 1,   0,   0, heap_grow,              Heap,             Standard      => Param1;

    // row 9: log 0x90-0x93 / status 0x96-0x97 / storage 0x98-0x9F
    LOG1           = 0x90: 0,   2,   0, log_1,                  Host(Log),        Standard      => Double<X>;
    LOG2           = 0x91: 0,   3,   0, log_2,                  Host(Log),        Standard      => Triple<X>;
    LOG3           = 0x92: 0,   4,   0, log_3,                  Host(Log),        Standard      => Quad<X>;
    LOG4           = 0x93: 0,   5,   0, log_4,                  Host(Log),        Standard      => Quint<X>;
    ____________94 = 0x94;
    ____________95 = 0x95;
    SPUT           = 0x96: 0,   2,   0, status_put,             Host(Status),     Standard      => Double<X>;
    SGET           = 0x97: 0,   1,   1, status_get,             Host(Status),     Standard      => Single<X>;
    SSTAT          = 0x98: 0,   1,   1, storage_stat,           Host(Storage),    Standard      => Single<X>;
    SLOAD          = 0x99: 0,   1,   1, storage_load,           Host(Storage),    Standard      => Single<X>;
    SPATCH         = 0x9a: 0,   3,   1, storage_patch,          Host(Storage),    Standard      => Triple<X>;
    SEDIT          = 0x9b: 0,   2,   0, storage_edit,           Host(Storage),    Standard      => Double<X>;
    SDEL           = 0x9c: 0,   1,   0, storage_del,            Host(Storage),    Standard      => Single<X>;
    SNEW           = 0x9d: 0,   3,   0, storage_new,            Host(Storage),    Standard      => Triple<X>;
    SRECV          = 0x9e: 0,   2,   0, storage_recv,           Host(Storage),    Standard      => Double<X>;
    SRENT          = 0x9f: 0,   2,   0, storage_rent,           Host(Storage),    Standard      => Double<X>;

    // row A: logic+compare 0xA0-0xA8 / bit 0xAB-0xAF
    AND            = 0xa0: 0,   2,   1, and,                    Logic,            Standard      => Double<X>;
    OR             = 0xa1: 0,   2,   1, or,                     Logic,            Standard      => Double<X>;
    EQ             = 0xa2: 0,   2,   1, equal,                  Logic,            Standard      => Double<X>;
    NEQ            = 0xa3: 0,   2,   1, not_equal,              Logic,            Standard      => Double<X>;
    LT             = 0xa4: 0,   2,   1, less_than,              Logic,            Standard      => Double<X>;
    GT             = 0xa5: 0,   2,   1, greater_than,           Logic,            Standard      => Double<X>;
    LE             = 0xa6: 0,   2,   1, less_equal,             Logic,            Standard      => Double<X>;
    GE             = 0xa7: 0,   2,   1, greater_equal,          Logic,            Standard      => Double<X>;
    NOT            = 0xa8: 0,   1,   1, not,                    Logic,            Standard      => Single<X>;
    ____________a9 = 0xa9;
    ____________aa = 0xaa;
    BSHR           = 0xab: 0,   2,   1, bit_shr,                Logic,            Standard      => Double<X>;
    BSHL           = 0xac: 0,   2,   1, bit_shl,                Logic,            Standard      => Double<X>;
    BXOR           = 0xad: 0,   2,   1, bit_xor,                Logic,            Standard      => Double<X>;
    BOR            = 0xae: 0,   2,   1, bit_or,                 Logic,            Standard      => Double<X>;
    BAND           = 0xaf: 0,   2,   1, bit_and,                Logic,            Standard      => Double<X>;

    // row B: scalar arithmetic 0xB0-0xBD
    ADD            = 0xb0: 0,   2,   1, add,                    Arithmetic,       Standard      => Double<X>;
    SUB            = 0xb1: 0,   2,   1, sub,                    Arithmetic,       Standard      => Double<X>;
    MUL            = 0xb2: 0,   2,   1, mul,                    Arithmetic,       Standard      => Double<X>;
    DIV            = 0xb3: 0,   2,   1, div,                    Arithmetic,       Standard      => Double<X>;
    MOD            = 0xb4: 0,   2,   1, mod,                    Arithmetic,       Standard      => Double<X>;
    POW            = 0xb5: 0,   2,   1, pow,                    Arithmetic,       Standard      => Double<X>;
    SQRT           = 0xb6: 0,   1,   1, sqrt,                   Arithmetic,       Standard      => Single<X>;
    SQRTUP         = 0xb7: 0,   1,   1, sqrt_up,                Arithmetic,       Standard      => Single<X>;
    MAX            = 0xb8: 0,   2,   1, max,                    Arithmetic,       Standard      => Double<X>;
    MIN            = 0xb9: 0,   2,   1, min,                    Arithmetic,       Standard      => Double<X>;
    CLAMP          = 0xba: 0,   3,   1, clamp,                  Arithmetic,       Standard      => Triple<X>;
    ABSDIFF        = 0xbb: 0,   2,   1, abs_diff,               Arithmetic,       Standard      => Double<X>;
    INC            = 0xbc: 1,   1,   1, increase,               Arithmetic,       Standard      => Param1Single<X>;
    DEC            = 0xbd: 1,   1,   1, decrease,               Arithmetic,       Standard      => Param1Single<X>;
    ____________be = 0xbe;
    ____________bf = 0xbf;

    // row C: multi-operand arithmetic 0xC0-0xC7 / finance 0xCA-0xCF
    ADDMOD         = 0xc0: 0,   3,   1, add_mod,                Arithmetic,       Standard      => Triple<X>;
    MULMOD         = 0xc1: 0,   3,   1, mul_mod,                Arithmetic,       Standard      => Triple<X>;
    MULADD         = 0xc2: 0,   3,   1, mul_add,                Arithmetic,       Standard      => Triple<X>;
    MULSUB         = 0xc3: 0,   3,   1, mul_sub,                Arithmetic,       Standard      => Triple<X>;
    DIVUP          = 0xc4: 0,   2,   1, div_up,                 Arithmetic,       Standard      => Double<X>;
    DIVEXACT       = 0xc5: 0,   2,   1, div_exact_op,           Arithmetic,       Standard      => Double<X>;
    MULDIV         = 0xc6: 0,   3,   1, mul_div,                Arithmetic,       Standard      => Triple<X>;
    MULDIVUP       = 0xc7: 0,   3,   1, mul_div_up,             Arithmetic,       Standard      => Triple<X>;
    ____________c8 = 0xc8;
    ____________c9 = 0xc9;
    FINPOW3        = 0xca: 1,   3,   1, fin_pow3,               Arithmetic,       Finance       => Param1Triple<X>;
    FINP4          = 0xcb: 1,   4,   1, fin_p4,                 Arithmetic,       Finance       => Param1Quad<X>;
    FINP3          = 0xcc: 1,   3,   1, fin_p3,                 Arithmetic,       Finance       => Param1Triple<X>;
    FIN4           = 0xcd: 1,   4,   1, fin_4,                  Arithmetic,       Finance       => Param1Quad<X>;
    FIN3           = 0xce: 1,   3,   1, fin_3,                  Arithmetic,       Finance       => Param1Triple<X>;
    FIN2           = 0xcf: 1,   2,   1, fin_2,                  Arithmetic,       Finance       => Param1Double<X>;

    // row D: reserved for future opcode families
    ____________d0 = 0xd0;
    ____________d1 = 0xd1;
    ____________d2 = 0xd2;
    ____________d3 = 0xd3;
    ____________d4 = 0xd4;
    ____________d5 = 0xd5;
    ____________d6 = 0xd6;
    ____________d7 = 0xd7;
    ____________d8 = 0xd8;
    ____________d9 = 0xd9;
    ____________da = 0xda;
    ____________db = 0xdb;
    ____________dc = 0xdc;
    ____________dd = 0xdd;
    ____________de = 0xde;
    ____________df = 0xdf;

    // row E: branch 0xE0-0xE6 / control+return 0xE7-0xEF
    JMPL           = 0xe0: 2,   0,   0, jump_long,              Control,          Standard      => Param2;
    JMPS           = 0xe1: 1,   0,   0, jump_offset,            Control,          Standard      => Param1;
    JMPSL          = 0xe2: 2,   0,   0, jump_offset_long,       Control,          Standard      => Param2;
    BRL            = 0xe3: 2,   1,   0, branch_long,            Control,          Standard      => Param2Single<X>;
    BRS            = 0xe4: 1,   1,   0, branch_offset,          Control,          Standard      => Param1Single<X>;
    BRSL           = 0xe5: 2,   1,   0, branch_offset_long,     Control,          Standard      => Param2Single<X>;
    BRSLN          = 0xe6: 2,   1,   0, branch_offset_long_not, Control,          Standard      => Param2Single<X>;
    ____________e7 = 0xe7;
    ____________e8 = 0xe8;
    ____________e9 = 0xe9;
    REQ            = 0xea: 0,   2,   0, require,                Control,          Standard      => Double<X>;
    AST            = 0xeb: 0,   1,   0, assert,                 Control,          Standard      => Single<X>;
    ERR            = 0xec: 0,   1,   0, throw,                  Control,          Standard      => Single<X>;
    ABT            = 0xed: 0,   0,   0, abort,                  Control,          Standard      => Leaf;
    RET            = 0xee: 0,   1,   0, return,                 Control,          Standard      => Single<X>;
    END            = 0xef: 0,   0,   0, end,                    Control,          Standard      => Leaf;

    // row F: IR nodes (never in runtime bytecode) / gas+misc 0xFD-0xFF
    IRBYTECODE     = 0xf0: 2, 255,   0, ir_bytecode,            IrOnly,           Bytecodes;
    IRLISTR        = 0xf1: 2, 255,   1, ir_list_expr,           IrOnly,           Array         => Array<X>;
    IRBLOCK        = 0xf2: 2, 255,   0, ir_block,               IrOnly,           Array         => Array<X>;
    IRBLOCKR       = 0xf3: 2, 255,   1, ir_block_expr,          IrOnly,           Array         => Array<X>;
    IRIF           = 0xf4: 0,   3,   0, ir_if,                  IrOnly,           Branch        => Triple<X>;
    IRIFR          = 0xf5: 0,   3,   1, ir_if_expr,             IrOnly,           Branch        => Triple<X>;
    IRWHILE        = 0xf6: 0,   2,   0, ir_while,               IrOnly,           While         => Double<X>;
    IRBREAK        = 0xf7: 0,   0,   0, ir_break,               IrOnly,           LoopControl   => Leaf;
    IRCONTINUE     = 0xf8: 0,   0,   0, ir_continue,            IrOnly,           LoopControl   => Leaf;
    IRLEAVE        = 0xf9: 1,   0,   0, ir_leave,               IrOnly,           Leave;
    IRLIST         = 0xfa: 2, 255,   0, ir_list,                IrOnly,           Array         => Array<X>;
    ____________fb = 0xfb;
    ____________fc = 0xfc;
    BURN           = 0xfd: 2,   0,   0, gas_burn,               Control,          Standard      => Param2;
    NOP            = 0xfe: 0,   0,   0, nop,                    Control,          Standard      => Leaf;
    NT             = 0xff: 0,   0,   0, never_touch,            Control,          Standard      => Leaf;
}

impl Bytecode {
    #[inline]
    pub fn is_user_call_inst(self) -> bool {
        matches!(self.exec_class(), ExecClass::Host(HostKind::UserCall))
    }

    #[inline]
    pub fn is_fin_family(self) -> bool {
        self.ir_form() == IrForm::Finance
    }

    #[inline]
    pub fn is_ir_node(self) -> bool {
        self.exec_class() == ExecClass::IrOnly
    }

    /// Byte length of the instruction starting at `codes[pc]`, including the
    /// opcode byte and all immediate bytes. `PBUF`/`PBUFL` carry a length
    /// prefix inside their parameter area, so the plain `metadata().param`
    /// is not the whole story (this is the desync the old tree's lockbox
    /// test guards against). Returns `None` on truncation.
    pub fn inst_len_at(codes: &[u8], pc: usize) -> Option<usize> {
        decode_instruction(codes, pc).ok().map(|i| i.len())
    }
}

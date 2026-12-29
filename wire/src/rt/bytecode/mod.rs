//! The old-VM bytecode table, ported verbatim from `old/vm/src/rt/bytecode.rs`.
//!
//! Variant names and opcode bytes are consensus wire naming: mainnet deployed
//! code (the nine P2SH lockboxes at heights 768358..784301 pinned in the old
//! tree's tests) was validated by the live network under exactly this map.
//! Reserved slots stay invalid; renaming or renumbering anything here forks
//! mainnet replay.

mod decode;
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

#[repr(u8)]
#[allow(non_camel_case_types)]
#[derive(Default, PartialEq, Debug, Clone, Copy)]
pub enum Bytecode {
    // row 0: protocol-family window, opcode == action family byte
    #[default]
    ACTION = 0x00,
    ____________01 = 0x01,
    ____________02 = 0x02,
    ____________03 = 0x03,
    ____________04 = 0x04,
    ____________05 = 0x05,
    ACTVIEW = 0x06,
    ACTENV = 0x07,
    NTENV = 0x08,
    NTCTL = 0x09,
    NTFUNC = 0x0a,
    ____________0b = 0x0b,
    ____________0c = 0x0c,
    ____________0d = 0x0d,
    ____________0e = 0x0e,
    ____________0f = 0x0f,

    // row 1: code-call family (0x12..=0x1c)
    ____________10 = 0x10,
    ____________11 = 0x11, // permanently retired, stays invalid forever
    CODE_CALL = 0x12,
    CALL = 0x13,
    CALLEXT = 0x14,
    CALLEXTVIEW = 0x15,
    CALLUSEVIEW = 0x16,
    CALLUSEPURE = 0x17,
    CALLTHIS = 0x18,
    CALLSELF = 0x19,
    CALLSUPER = 0x1a,
    CALLSELFVIEW = 0x1b,
    CALLSELFPURE = 0x1c,
    ____________1d = 0x1d,
    ____________1e = 0x1e,
    ____________1f = 0x1f,

    // row 2: push immediates
    PU8 = 0x20,
    PU16 = 0x21,
    PBUF = 0x22,
    PBUFL = 0x23,
    P0 = 0x24,
    P1 = 0x25,
    P2 = 0x26,
    P3 = 0x27,
    PNIL = 0x28,
    PNBUF = 0x29,
    PTRUE = 0x2a,
    PFALSE = 0x2b,
    ____________2c = 0x2c,
    ____________2d = 0x2d,
    ____________2e = 0x2e,
    ____________2f = 0x2f,

    // row 3: cast 0x30-0x37 / type 0x38-0x3C
    CU8 = 0x30,
    CU16 = 0x31,
    CU32 = 0x32,
    CU64 = 0x33,
    CU128 = 0x34,
    ____________35 = 0x35,
    CBYTES = 0x36,
    CTO = 0x37,
    TNIL = 0x38,
    TLIST = 0x39,
    TMAP = 0x3a,
    TIS = 0x3b,
    TID = 0x3c,
    ____________3d = 0x3d,
    ____________3e = 0x3e,
    ____________3f = 0x3f,

    // row 4: stack 0x40-0x47 / bytes+buffer 0x48-0x4F
    DUP = 0x40,
    DUPN = 0x41,
    POP = 0x42,
    POPN = 0x43,
    ROLL0 = 0x44,
    ROLL = 0x45,
    SWAP = 0x46,
    REV = 0x47,
    CAT = 0x48,
    JOIN = 0x49,
    BYTE = 0x4a,
    CUT = 0x4b,
    LEFT = 0x4c,
    RIGHT = 0x4d,
    LDROP = 0x4e,
    RDROP = 0x4f,

    // row 5: overflow 0x50-0x51 / bytes write 0x52 / compo 0x58-0x5F
    SIZE = 0x50,
    CHOOSE = 0x51,
    BUFSET = 0x52,
    ____________53 = 0x53,
    ____________54 = 0x54,
    ____________55 = 0x55,
    ____________56 = 0x56,
    ____________57 = 0x57,
    NEWLIST = 0x58,
    NEWMAP = 0x59,
    PACKLIST = 0x5a,
    PACKMAP = 0x5b,
    INSERT = 0x5c,
    REMOVE = 0x5d,
    CLEAR = 0x5e,
    MERGE = 0x5f,

    // row 6: compo read / transform
    LENGTH = 0x60,
    HASKEY = 0x61,
    ITEMGET = 0x62,
    KEYS = 0x63,
    VALUES = 0x64,
    TAKEFIRST = 0x65,
    TAKELAST = 0x66,
    APPEND = 0x67,
    CLONE = 0x68,
    UNPACK = 0x69,
    PACKTUPLE = 0x6a,
    TUPLE2LIST = 0x6b,
    ITEMSET = 0x6c,
    ITEMCAT = 0x6d,
    ____________6e = 0x6e,
    ____________6f = 0x6f,

    // row 7: global/memory 0x70-0x76 + locals 0x79-0x7F
    GPUT = 0x70,
    GGET = 0x71,
    MPUT = 0x72,
    MGET = 0x73,
    MONCE = 0x74,
    MTAKE = 0x75,
    MPATCH = 0x76,
    ____________77 = 0x77,
    ____________78 = 0x78,
    XLG = 0x79,
    XOP = 0x7a,
    GET = 0x7b,
    PUT = 0x7c,
    GETX = 0x7d,
    PUTX = 0x7e,
    ALLOC = 0x7f,

    // row 8: locals 0x80-0x83 / free 0x84-0x88 / heap 0x89-0x8F
    GET0 = 0x80,
    GET1 = 0x81,
    GET2 = 0x82,
    GET3 = 0x83,
    ____________84 = 0x84,
    ____________85 = 0x85,
    ____________86 = 0x86,
    ____________87 = 0x87,
    ____________88 = 0x88,
    HREADUL = 0x89,
    HREADU = 0x8a,
    HWRITEXL = 0x8b,
    HWRITEX = 0x8c,
    HREAD = 0x8d,
    HWRITE = 0x8e,
    HGROW = 0x8f,

    // row 9: log 0x90-0x93 / status 0x96-0x97 / storage 0x98-0x9F
    LOG1 = 0x90,
    LOG2 = 0x91,
    LOG3 = 0x92,
    LOG4 = 0x93,
    ____________94 = 0x94,
    ____________95 = 0x95,
    SPUT = 0x96,
    SGET = 0x97,
    SSTAT = 0x98,
    SLOAD = 0x99,
    SPATCH = 0x9a,
    SEDIT = 0x9b,
    SDEL = 0x9c,
    SNEW = 0x9d,
    SRECV = 0x9e,
    SRENT = 0x9f,

    // row A: logic+compare 0xA0-0xA8 / bit 0xAB-0xAF
    AND = 0xa0,
    OR = 0xa1,
    EQ = 0xa2,
    NEQ = 0xa3,
    LT = 0xa4,
    GT = 0xa5,
    LE = 0xa6,
    GE = 0xa7,
    NOT = 0xa8,
    ____________a9 = 0xa9,
    ____________aa = 0xaa,
    BSHR = 0xab,
    BSHL = 0xac,
    BXOR = 0xad,
    BOR = 0xae,
    BAND = 0xaf,

    // row B: scalar arithmetic 0xB0-0xBD
    ADD = 0xb0,
    SUB = 0xb1,
    MUL = 0xb2,
    DIV = 0xb3,
    MOD = 0xb4,
    POW = 0xb5,
    SQRT = 0xb6,
    SQRTUP = 0xb7,
    MAX = 0xb8,
    MIN = 0xb9,
    CLAMP = 0xba,
    ABSDIFF = 0xbb,
    INC = 0xbc,
    DEC = 0xbd,
    ____________be = 0xbe,
    ____________bf = 0xbf,

    // row C: multi-operand arithmetic 0xC0-0xC7 / finance 0xCA-0xCF
    ADDMOD = 0xc0,
    MULMOD = 0xc1,
    MULADD = 0xc2,
    MULSUB = 0xc3,
    DIVUP = 0xc4,
    DIVEXACT = 0xc5,
    MULDIV = 0xc6,
    MULDIVUP = 0xc7,
    ____________c8 = 0xc8,
    ____________c9 = 0xc9,
    FINPOW3 = 0xca,
    FINP4 = 0xcb,
    FINP3 = 0xcc,
    FIN4 = 0xcd,
    FIN3 = 0xce,
    FIN2 = 0xcf,

    // row D: reserved for future opcode families
    ____________d0 = 0xd0,
    ____________d1 = 0xd1,
    ____________d2 = 0xd2,
    ____________d3 = 0xd3,
    ____________d4 = 0xd4,
    ____________d5 = 0xd5,
    ____________d6 = 0xd6,
    ____________d7 = 0xd7,
    ____________d8 = 0xd8,
    ____________d9 = 0xd9,
    ____________da = 0xda,
    ____________db = 0xdb,
    ____________dc = 0xdc,
    ____________dd = 0xdd,
    ____________de = 0xde,
    ____________df = 0xdf,

    // row E: branch 0xE0-0xE6 / control+return 0xE7-0xEF
    JMPL = 0xe0,
    JMPS = 0xe1,
    JMPSL = 0xe2,
    BRL = 0xe3,
    BRS = 0xe4,
    BRSL = 0xe5,
    BRSLN = 0xe6,
    ____________e7 = 0xe7,
    ____________e8 = 0xe8,
    ____________e9 = 0xe9,
    REQ = 0xea,
    AST = 0xeb,
    ERR = 0xec,
    ABT = 0xed,
    RET = 0xee,
    END = 0xef,

    // row F: IR nodes (never in runtime bytecode) / gas+misc 0xFD-0xFF
    IRBYTECODE = 0xf0,
    IRLIST = 0xf1,
    IRBLOCK = 0xf2,
    IRBLOCKR = 0xf3,
    IRIF = 0xf4,
    IRIFR = 0xf5,
    IRWHILE = 0xf6,
    IRBREAK = 0xf7,
    IRCONTINUE = 0xf8,
    IRLEAVE = 0xf9,
    ____________fa = 0xfa,
    ____________fb = 0xfb,
    ____________fc = 0xfc,
    BURN = 0xfd,
    NOP = 0xfe,
    NT = 0xff,
}

impl Bytecode {
    /// Whether the opcode belongs to the user-call family (0x12..=0x1c).
    #[inline]
    pub fn is_user_call_inst(self) -> bool {
        (self as u8) >= Bytecode::CODE_CALL as u8 && (self as u8) <= Bytecode::CALLSELFPURE as u8
    }

    /// Whether the opcode belongs to the FIN family (0xca..=0xcf).
    #[inline]
    pub fn is_fin_family(self) -> bool {
        (self as u8) >= Bytecode::FINPOW3 as u8 && (self as u8) <= Bytecode::FIN2 as u8
    }

    /// The IR node opcodes (f0..f9): never valid in runtime bytecode.
    #[inline]
    pub fn is_ir_node(self) -> bool {
        (self as u8) >= Bytecode::IRBYTECODE as u8 && (self as u8) <= Bytecode::IRLEAVE as u8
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

//! Opcode parameter widths, stack effects and canonical mnemonics.

use super::{Bytecode, BytecodeMetadata};
use crate::rt::error::{ItrErr, ItrErrCode, VmrtRes};
use Bytecode::*;

macro_rules! bytecode_metadata_define {
    ( $( $inst:ident : $p:expr, $i:expr, $o:expr , $s:ident)+ ) => {
        // Generate both lookups from the same opcode list. Keep the enum
        // conversion checked, without a 188-arm comparison chain or transmute.
        static OPCODES: [Option<Bytecode>; 256] = {
            let mut slots = [None; 256];
            $(slots[$inst as usize] = Some($inst);)+
            slots
        };
        static METADATA: [BytecodeMetadata; 256] = {
            let mut slots = [BytecodeMetadata {
                valid: false, param: 0, input: 0, output: 0, intro: "",
            }; 256];
            $(slots[$inst as usize] = BytecodeMetadata {
                valid: true, param: $p, input: $i, output: $o, intro: stringify!($s),
            };)+
            slots
        };

        impl Bytecode {
            #[inline]
            pub fn metadata(&self) -> BytecodeMetadata {
                METADATA[*self as usize]
            }

            pub fn parse(s: &str) -> Option<Self> {
                match s {
                    $(
                    stringify!($inst) => Some($inst),
                    )+
                    _ => None
                }
            }

            pub fn parse_intro(s: &str) -> Option<Self> {
                match s {
                    $(
                    stringify!($s) => Some($inst),
                    )+
                    _ => None
                }
            }

            #[inline]
            pub fn try_from_u8(v: u8) -> VmrtRes<Self> {
                OPCODES[v as usize].ok_or_else(|| {
                    ItrErr::new(ItrErrCode::InstInvalid, &format!("bytecode 0x{:02x} is invalid", v))
                })
            }
        }
        #[macro_export]
        macro_rules! bytecode_intro_sig {
            $(
                ($s) => {
                    ($crate::rt::Bytecode::$inst, ($p) as usize, ($i) as usize, ($o) as usize)
                };
            )+
        }
    };
}

/* params, stack input, stack output */
bytecode_metadata_define! {
    ACTION     : 1, 1, 0,     action
    ACTVIEW    : 1, 1, 1,     actview
    ACTENV     : 1, 0, 1,     actenv
    NTENV      : 1, 0, 1,     native_env
    NTCTL      : 1, 1, 1,     native_ctl
    NTFUNC     : 1, 1, 1,     native_func

    CODE_CALL    : 1+4, 1, 0,   code_call
    CALL         :   6, 1, 1,   call
    CALLEXT      : 1+4, 1, 1,   callext
    CALLEXTVIEW  : 1+4, 1, 1,   callextview
    CALLUSEVIEW  : 1+4, 1, 1,   calluseview
    CALLUSEPURE  : 1+4, 1, 1,   callusepure
    CALLTHIS     :   4, 1, 1,   callthis
    CALLSELF     :   4, 1, 1,   callself
    CALLSUPER    :   4, 1, 1,   callsuper
    CALLSELFVIEW :   4, 1, 1,   callselfview
    CALLSELFPURE :   4, 1, 1,   callselfpure

    PU8        : 1, 0, 1,     push_u8
    PU16       : 2, 0, 1,     push_u16
    PBUF       : 1, 0, 1,     push_buf
    PBUFL      : 2, 0, 1,     push_buf_long
    P0         : 0, 0, 1,     push_0
    P1         : 0, 0, 1,     push_1
    P2         : 0, 0, 1,     push_2
    P3         : 0, 0, 1,     push_3
    PNBUF      : 0, 0, 1,     push_empty_buf
    PNIL       : 0, 0, 1,     push_nil
    PTRUE      : 0, 0, 1,     push_true
    PFALSE     : 0, 0, 1,     push_false

    CU8        : 0, 1, 1,     cast_u8
    CU16       : 0, 1, 1,     cast_u16
    CU32       : 0, 1, 1,     cast_u32
    CU64       : 0, 1, 1,     cast_u64
    CU128      : 0, 1, 1,     cast_u128
    CBYTES     : 0, 1, 1,     cast_bytes
    CTO        : 1, 1, 1,     cast_to
    TNIL       : 0, 1, 1,     type_is_nil
    TLIST      : 0, 1, 1,     type_is_list
    TMAP       : 0, 1, 1,     type_is_map
    TIS        : 1, 1, 1,     type_is
    TID        : 0, 1, 1,     type_id

    DUP        : 0, 0, 1,     dup
    DUPN       : 1, 0, 255,   dup_n
    POP        : 0, 255, 0,   pop
    POPN       : 1, 255, 0,   pop_n
    ROLL0      : 0, 0, 1,     roll_0
    ROLL       : 1, 0, 1,     roll
    SWAP       : 0, 2, 2,     swap
    REV        : 1, 255, 255, reverse
    CAT        : 0, 2, 1,     concat
    JOIN       : 1, 255, 1,   join
    BYTE       : 0, 2, 1,     byte
    CUT        : 0, 3, 1,     buf_cut
    LEFT       : 1, 1, 1,     buf_left
    RIGHT      : 1, 1, 1,     buf_right
    LDROP      : 1, 1, 1,     buf_left_drop
    RDROP      : 1, 1, 1,     buf_right_drop
    SIZE       : 0, 1, 1,     size
    CHOOSE     : 0, 3, 1,     choose
    BUFSET     : 0, 3, 1,     buf_set

    NEWLIST    : 0, 0, 1,     new_list
    NEWMAP     : 0, 0, 1,     new_map
    PACKLIST   : 0, 255, 1,   pack_list
    PACKMAP    : 0, 255, 1,   pack_map
    INSERT     : 0, 3, 1,     insert
    REMOVE     : 0, 2, 1,     remove
    CLEAR      : 0, 1, 1,     clear
    MERGE      : 0, 2, 1,     merge
    LENGTH     : 0, 1, 1,     length
    HASKEY     : 0, 2, 1,     has_key
    ITEMGET    : 0, 2, 1,     item_get
    KEYS       : 0, 1, 1,     keys
    VALUES     : 0, 1, 1,     values
    TAKEFIRST  : 0, 1, 1,     take_first
    TAKELAST   : 0, 1, 1,     take_last
    APPEND     : 0, 2, 1,     append
    CLONE      : 0, 1, 1,     clone
    PACKTUPLE  : 0, 255, 1,   pack_tuple
    TUPLE2LIST : 0, 1, 1,     tuple_to_list
    ITEMSET    : 0, 3, 1,     item_set
    ITEMCAT    : 0, 1, 1,     item_concat
    UNPACK     : 0, 2, 0,     unpack

    XLG        : 1, 1, 1,     local_logic
    XOP        : 1, 1, 0,     local_operand
    GET        : 1, 0, 1,     local
    PUT        : 1, 1, 0,     local_put
    GETX       : 0, 1, 1,     local_x
    PUTX       : 0, 2, 0,     local_x_put
    ALLOC      : 1, 0, 0,     local_alloc
    GET0       : 0, 0, 1,     local_0
    GET1       : 0, 0, 1,     local_1
    GET2       : 0, 0, 1,     local_2
    GET3       : 0, 0, 1,     local_3

    LOG1       : 0, 2, 0,     log_1
    LOG2       : 0, 3, 0,     log_2
    LOG3       : 0, 4, 0,     log_3
    LOG4       : 0, 5, 0,     log_4

    HREADUL    : 2, 0, 1,     heap_read_uint_long
    HREADU     : 1, 0, 1,     heap_read_uint
    HWRITEXL   : 2, 1, 0,     heap_write_xl
    HWRITEX    : 1, 1, 0,     heap_write_x
    HREAD      : 0, 2, 1,     heap_read
    HWRITE     : 0, 2, 0,     heap_write
    HGROW      : 1, 0, 0,     heap_grow

    GPUT       : 0, 2, 0,     global_put
    GGET       : 0, 1, 1,     global_get
    MPUT       : 0, 2, 0,     memory_put
    MGET       : 0, 1, 1,     memory_get
    MONCE      : 0, 2, 0,     memory_once
    MTAKE      : 0, 1, 1,     memory_take
    MPATCH     : 0, 3, 1,     memory_patch
    SPUT       : 0, 2, 0,     status_put
    SGET       : 0, 1, 1,     status_get

    SSTAT      : 0, 1, 1,     storage_stat
    SLOAD      : 0, 1, 1,     storage_load
    SPATCH     : 0, 3, 1,     storage_patch
    SEDIT      : 0, 2, 0,     storage_edit
    SDEL       : 0, 1, 0,     storage_del
    SNEW       : 0, 3, 0,     storage_new
    SRECV      : 0, 2, 0,     storage_recv
    SRENT      : 0, 2, 0,     storage_rent

    AND        : 0, 2, 1,     and
    OR         : 0, 2, 1,     or
    EQ         : 0, 2, 1,     equal
    NEQ        : 0, 2, 1,     not_equal
    LT         : 0, 2, 1,     less_than
    GT         : 0, 2, 1,     greater_than
    LE         : 0, 2, 1,     less_equal
    GE         : 0, 2, 1,     greater_equal
    NOT        : 0, 1, 1,     not

    BSHR       : 0, 2, 1,     bit_shr
    BSHL       : 0, 2, 1,     bit_shl
    BXOR       : 0, 2, 1,     bit_xor
    BOR        : 0, 2, 1,     bit_or
    BAND       : 0, 2, 1,     bit_and

    ADD        : 0, 2, 1,     add
    SUB        : 0, 2, 1,     sub
    MUL        : 0, 2, 1,     mul
    DIV        : 0, 2, 1,     div
    DIVUP      : 0, 2, 1,     div_up
    DIVEXACT   : 0, 2, 1,     div_exact_op
    MOD        : 0, 2, 1,     mod
    POW        : 0, 2, 1,     pow
    SQRT       : 0, 1, 1,     sqrt
    SQRTUP     : 0, 1, 1,     sqrt_up
    MAX        : 0, 2, 1,     max
    MIN        : 0, 2, 1,     min
    CLAMP      : 0, 3, 1,     clamp
    ABSDIFF    : 0, 2, 1,     abs_diff
    INC        : 1, 1, 1,     increase
    DEC        : 1, 1, 1,     decrease

    ADDMOD     : 0, 3, 1,     add_mod
    MULMOD     : 0, 3, 1,     mul_mod
    MULADD     : 0, 3, 1,     mul_add
    MULSUB     : 0, 3, 1,     mul_sub
    MULDIV     : 0, 3, 1,     mul_div
    MULDIVUP   : 0, 3, 1,     mul_div_up

    FIN2       : 1, 2, 1,     fin_2
    FIN3       : 1, 3, 1,     fin_3
    FIN4       : 1, 4, 1,     fin_4
    FINP3      : 1, 3, 1,     fin_p3
    FINP4      : 1, 4, 1,     fin_p4
    FINPOW3    : 1, 3, 1,     fin_pow3

    JMPL       : 2, 0, 0,     jump_long
    JMPS       : 1, 0, 0,     jump_offset
    JMPSL      : 2, 0, 0,     jump_offset_long
    BRL        : 2, 1, 0,     branch_long
    BRS        : 1, 1, 0,     branch_offset
    BRSL       : 2, 1, 0,     branch_offset_long
    BRSLN      : 2, 1, 0,     branch_offset_long_not

    RET        : 0, 1, 0,     return
    END        : 0, 0, 0,     end
    AST        : 0, 1, 0,     assert
    ERR        : 0, 1, 0,     throw
    ABT        : 0, 0, 0,     abort
    REQ        : 0, 2, 0,     require

    IRBYTECODE : 2, 255, 0,   ir_bytecode
    IRLIST     : 2, 255, 1,   ir_list
    IRBLOCK    : 2, 255, 0,   ir_block
    IRBLOCKR   : 2, 255, 1,   ir_block_expr
    IRIF       : 0, 3, 0,     ir_if
    IRIFR      : 0, 3, 1,     ir_if_expr
    IRWHILE    : 0, 2, 0,     ir_while
    IRBREAK    : 0, 0, 0,     ir_break
    IRCONTINUE : 0, 0, 0,     ir_continue
    IRLEAVE    : 1, 0, 0,     ir_leave

    BURN       : 2, 0, 0,     gas_burn
    NOP        : 0, 0, 0,     nop
    NT         : 0, 0, 0,     never_touch
}

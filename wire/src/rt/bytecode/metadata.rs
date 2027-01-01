//! Generate the public opcode API and independent, byte-indexed lookup tables.

macro_rules! define_bytecodes {
    (@effect IrOnly, $i:literal, $o:literal) => { StackEffect::IrOnly };
    (@effect $class:ident, $i:literal, $o:literal) => {{
        assert!($i != 255 && $o != 255, "dynamic stack effect must be explicit");
        StackEffect::Fixed { input: $i, output: $o }
    }};
    (@effect $class:ident, $i:literal, $o:literal, Fixed($in:literal, $out:literal)) => {
        StackEffect::Fixed { input: $in, output: $out }
    };
    (@effect $class:ident, $i:literal, $o:literal, $effect:ident) => {
        StackEffect::$effect
    };
    ($(
        $(#[$attr:meta])* $inst:ident = $byte:literal
        $(: $p:literal, $i:literal, $o:literal, $intro:ident,
            $class:ident $(($host:ident))?, $form:ident $(, $effect:ident $(($read:literal, $write:literal))?)? $(=> $shape:ident $(<$x:ident>)?)?)?;
    )+) => {
        #[repr(u8)]
        #[allow(non_camel_case_types)]
        #[derive(Default, PartialEq, Debug, Clone, Copy)]
        pub enum Bytecode {
            $($(#[$attr])* $inst = $byte,)+
        }

        // Pass only typed instructions to the recursive IR generator.
        macro_rules! with_ir_opcodes {
            ($emit:ident) => {
                $emit! { $($($($inst $shape $(<$x>)?;)?)?)+ }
            };
        }
        pub(crate) use with_ir_opcodes;

        // Duplicate discriminants fail in the enum. This also rejects gaps.
        const _: [Bytecode; 256] = [$(Bytecode::$inst,)+];

        static METADATA: [BytecodeMetadata; 256] = {
            let mut slots = [BytecodeMetadata {
                valid: false, param: 0, input: 0, output: 0, intro: "",
            }; 256];
            $($(slots[$byte] = BytecodeMetadata {
                valid: true, param: $p, input: $i, output: $o, intro: stringify!($intro),
            };)?)+
            slots
        };

        static OPCODES: [Option<Bytecode>; 256] = {
            let mut slots = [None; 256];
            $(if METADATA[$byte].valid {
                slots[$byte] = Some(Bytecode::$inst);
            })+
            slots
        };

        static EXEC_CLASSES: [ExecClass; 256] = {
            let mut slots = [ExecClass::Reserved; 256];
            $($(slots[$byte] = ExecClass::$class $((HostKind::$host))?;)?)+
            slots
        };

        static IR_FORMS: [IrForm; 256] = {
            let mut slots = [IrForm::Reserved; 256];
            $($(slots[$byte] = IrForm::$form;)?)+
            slots
        };

        static STACK_EFFECTS: [StackEffect; 256] = {
            let mut slots = [StackEffect::Reserved; 256];
            $($(slots[$byte] = define_bytecodes!(@effect $class, $i, $o $(, $effect $(($read, $write))?)?);)?)+
            slots
        };

        // Buffer lengths are read from the complete fixed operand slice.
        const _: () = {
            $($(if matches!(IrForm::$form, IrForm::Buffer) {
                assert!(matches!($p, 1 | 2), "invalid buffer length width");
            })?)+
        };

        impl Bytecode {
            /// Historical opcode metadata. For dynamic arity and reads of
            /// existing stack values, use `StackShape::step` to track effects.
            #[inline]
            pub fn metadata(&self) -> BytecodeMetadata {
                METADATA[*self as usize]
            }

            #[inline]
            pub fn exec_class(self) -> ExecClass {
                EXEC_CLASSES[self as usize]
            }

            #[inline]
            pub fn ir_form(self) -> IrForm {
                IR_FORMS[self as usize]
            }

            #[inline]
            pub fn stack_effect(self) -> StackEffect {
                STACK_EFFECTS[self as usize]
            }

            /// Static prefix result convention, independent of validation.
            /// Raw-only operations affect the runtime stack but are not expressions.
            #[inline]
            pub fn return_value(self) -> bool {
                self.ir_form() != IrForm::RawOnly && self.metadata().output == 1
            }

            pub fn parse(s: &str) -> Option<Self> {
                match s {
                    $(stringify!($inst) => OPCODES[$byte],)+
                    _ => None,
                }
            }

            #[deny(unreachable_patterns)]
            pub fn parse_intro(s: &str) -> Option<Self> {
                match s {
                    $($(stringify!($intro) => Some(Self::$inst),)?)+
                    _ => None,
                }
            }

            #[inline]
            pub fn try_from_u8(v: u8) -> crate::rt::VmrtRes<Self> {
                OPCODES[v as usize].ok_or_else(|| {
                    crate::rt::ItrErr::new(crate::rt::ItrErrCode::InstInvalid,
                        &format!("bytecode 0x{:02x} is invalid", v))
                })
            }
        }

        #[macro_export]
        macro_rules! bytecode_intro_sig {
            $($(($intro) => {
                ($crate::rt::Bytecode::$inst, ($p) as usize, ($i) as usize, ($o) as usize)
            };)?)+
        }
    };
}

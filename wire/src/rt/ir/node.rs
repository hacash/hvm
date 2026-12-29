//! One recursive instruction tree. An extension is local to its consumer.
//! Only the closed form has a wire codec.
use super::literal::*;
use super::{IRNodeArray, IRNodeBytecodes};
use crate::rt::Bytecode;
use std::convert::Infallible;

pub type VmIR = IR<Infallible>;

/// Semantics needed to compose a language-specific expression with VM nodes.
/// No wire encoding or code generation hook is exposed to extensions.
pub trait IRExtension {
    fn bytecode(&self) -> u8;
    fn hasretval(&self) -> bool;
    fn print(&self) -> String;
    fn level(&self) -> u8 {
        0
    }
    fn subs(&self) -> usize {
        0
    }
    fn is_serialization_elided(&self) -> bool {
        false
    }
    fn checkretval(&self) -> sys::Rerr {
        check_result(self.hasretval(), self.bytecode())
    }
}

impl IRExtension for Infallible {
    fn bytecode(&self) -> u8 {
        match *self {}
    }
    fn hasretval(&self) -> bool {
        match *self {}
    }
    fn print(&self) -> String {
        match *self {}
    }
}

fn check_result(has_value: bool, opcode: u8) -> sys::Rerr {
    if has_value {
        return Ok(());
    }
    let c = Bytecode::try_from_u8(opcode)?;
    errf!(
        "IR build error: Inst {:?} ({}) does not have a return value",
        c,
        c.metadata().intro
    )
}

macro_rules! accessors {
    ($variant:ident, $ty:ty, $get:ident, $get_mut:ident) => {
        impl<X> From<$ty> for IR<X> {
            fn from(payload: $ty) -> Self {
                Self::$variant(payload)
            }
        }
        impl<X> IR<X> {
            pub fn $get(&self) -> Option<&$ty> {
                if let Self::$variant(inner) = self {
                    Some(inner)
                } else {
                    None
                }
            }
            pub fn $get_mut(&mut self) -> Option<&mut $ty> {
                if let Self::$variant(inner) = self {
                    Some(inner)
                } else {
                    None
                }
            }
        }
    };
}

// List each instruction shape once. Emit the matching payload type, projections
// and structural operations together so none can forget a child or swap operands.
macro_rules! ir_shapes {
    (
        leaves { $( $leaf:ident $leaf_ty:ident $lg:ident $lm:ident ; )* }
        operators { $( $op:ident $ty:ident $get:ident $get_mut:ident
            $( [$para:ident : $immediate:ty] )? ($($sub:ident),+) ; )* }
    ) => {
        #[derive(Debug, Clone)]
        pub enum IR<X = Infallible> {
            $($leaf($leaf_ty),)*
            $($op($ty<X>),)*
            Array(IRNodeArray<X>),
            Leave { depth: u8, value: Option<Box<Self>> },
            Ext(X),
        }
        $(
            accessors!($leaf, $leaf_ty, $lg, $lm);
            impl $leaf_ty {
                pub fn boxed<X>(self) -> Box<IR<X>> { IR::$leaf(self).boxed() }
            }
        )*
        $(
            #[derive(Debug, Clone)]
            pub struct $ty<X = Infallible> {
                pub hrtv: bool,
                pub inst: Bytecode,
                $(pub $para: $immediate,)?
                $(pub $sub: Box<IR<X>>),+
            }
            accessors!($op, $ty<X>, $get, $get_mut);
            impl<X> $ty<X> {
                pub fn boxed(self) -> Box<IR<X>> { IR::$op(self).boxed() }
                pub fn hasretval(&self) -> bool { self.hrtv }
                pub fn bytecode(&self) -> u8 { self.inst as u8 }
            }
        )*
        impl<X> IR<X> {
            /// Visit direct core operands in prefix order. The frontend owns
            /// the interpretation of children inside an extension payload.
            pub fn for_each_child<'a>(&'a self, mut f: impl FnMut(&'a Self)) {
                match self {
                    $(Self::$op(n) => { $(f(&n.$sub);)+ })*
                    Self::Array(block) => for item in &block.subs { f(item) },
                    Self::Leave { value: Some(n), .. } => f(n),
                    Self::Leave { value: None, .. } | Self::Ext(_) $(| Self::$leaf(_))* => (),
                }
            }
            /// Transform one level. Callers can carry scopes, record source
            /// positions or change extension type while descending the tree.
            pub fn try_map_children<Y, E>(&self,
                mut child: impl FnMut(&Self) -> Result<IR<Y>, E>,
                ext: impl FnOnce(&X) -> Result<IR<Y>, E>
            ) -> Result<IR<Y>, E> {
                Ok(match self {
                    $(Self::$leaf(n) => IR::$leaf(n.clone()),)*
                    $(Self::$op(n) => IR::$op($ty {
                        hrtv: n.hrtv, inst: n.inst,
                        $($para: n.$para.clone(),)?
                        $($sub: child(&n.$sub)?.boxed(),)+
                    }),)*
                    Self::Array(n) => IR::Array(IRNodeArray {
                        inst: n.inst,
                        subs: n.subs.iter().map(|s| child(s).map(IR::boxed)).collect::<Result<_, E>>()?,
                    }),
                    Self::Leave { depth, value } => IR::Leave {
                        depth: *depth, value: value.as_deref().map(child).transpose()?.map(IR::boxed)
                    },
                    Self::Ext(x) => ext(x)?,
                })
            }
        }
        impl<X: IRExtension> IR<X> {
            pub fn bytecode(&self) -> u8 {
                match self {
                    $(Self::$op(n) => n.bytecode(),)*
                    $(Self::$leaf(n) => n.bytecode(),)*
                    Self::Array(n) => n.inst as u8,
                    Self::Leave { .. } => Bytecode::IRLEAVE as u8,
                    Self::Ext(x) => x.bytecode(),
                }
            }
            pub fn hasretval(&self) -> bool {
                match self {
                    $(Self::$op(n) => n.hrtv,)*
                    $(Self::$leaf(n) => n.hasretval(),)*
                    Self::Array(n) => n.hasretval(),
                    Self::Leave { .. } => false,
                    Self::Ext(x) => x.hasretval(),
                }
            }
        }
    };
}

ir_shapes! {
    leaves {
        Empty IRNodeEmpty as_empty as_empty_mut;
        TopStackValue IRNodeTopStackValue as_top_stack_value as_top_stack_value_mut;
        Bytecodes IRNodeBytecodes as_bytecodes as_bytecodes_mut;
        Leaf IRNodeLeaf as_leaf as_leaf_mut;
        Param1 IRNodeParam1 as_param1 as_param1_mut;
        Param2 IRNodeParam2 as_param2 as_param2_mut;
        Params IRNodeParams as_params as_params_mut;
    }
    operators {
        Single IRNodeSingle as_single as_single_mut (subx);
        Double IRNodeDouble as_double as_double_mut (subx,suby);
        Triple IRNodeTriple as_triple as_triple_mut (subx,suby,subz);
        Quad IRNodeQuad as_quad as_quad_mut (subx,suby,subz,subw);
        Quint IRNodeQuint as_quint as_quint_mut (suba,subb,subc,subd,sube);
        Param1Single IRNodeParam1Single as_param1_single as_param1_single_mut [para:u8] (subx);
        Param1Double IRNodeParam1Double as_param1_double as_param1_double_mut [para:u8] (subx,suby);
        Param1Triple IRNodeParam1Triple as_param1_triple as_param1_triple_mut [para:u8] (subx,suby,subz);
        Param1Quad IRNodeParam1Quad as_param1_quad as_param1_quad_mut [para:u8] (subx,suby,subz,subw);
        Param2Single IRNodeParam2Single as_param2_single as_param2_single_mut [para:[u8;2]] (subx);
        ParamsSingle IRNodeParamsSingle as_params_single as_params_single_mut [para:Vec<u8>] (subx);
    }
}
accessors!(Array, IRNodeArray<X>, as_array, as_array_mut);

impl<X> IR<X> {
    pub fn boxed(self) -> Box<Self> {
        Box::new(self)
    }
    pub fn boxed_from(n: impl Into<Self>) -> Box<Self> {
        n.into().boxed()
    }
    pub fn as_ext(&self) -> Option<&X> {
        if let Self::Ext(x) = self {
            Some(x)
        } else {
            None
        }
    }
    pub fn as_ext_mut(&mut self) -> Option<&mut X> {
        if let Self::Ext(x) = self {
            Some(x)
        } else {
            None
        }
    }
    pub fn children(&self) -> Vec<&Self> {
        let mut out = Vec::new();
        self.for_each_child(|n| out.push(n));
        out
    }
    pub fn try_map_ext<Y, E>(
        &self,
        f: &mut impl FnMut(&X) -> Result<IR<Y>, E>,
    ) -> Result<IR<Y>, E> {
        if let Self::Ext(x) = self {
            return f(x);
        }
        self.try_map_children(|n| n.try_map_ext(f), |_| unreachable!())
    }
}

impl VmIR {
    pub fn lift<X>(&self) -> IR<X> {
        let result: Result<_, Infallible> = self.try_map_ext(&mut |x| match *x {});
        result.unwrap_or_else(|e| match e {})
    }
}

impl<X: IRExtension> IR<X> {
    pub fn subs(&self) -> usize {
        match self {
            Self::Ext(x) => x.subs(),
            Self::Array(n) => n.subs.len(),
            _ => {
                let mut count = 0;
                self.for_each_child(|_| count += 1);
                count
            }
        }
    }
    pub fn level(&self) -> u8 {
        match self {
            Self::Ext(x) => x.level(),
            Self::Double(n) => n.level(),
            _ => 0,
        }
    }
    pub fn checkretval(&self) -> sys::Rerr {
        if let Self::Ext(x) = self {
            return x.checkretval();
        }
        check_result(self.hasretval(), self.bytecode())
    }
    pub fn is_serialization_elided(&self) -> bool {
        match self {
            Self::Empty(_) => true,
            Self::Ext(x) => x.is_serialization_elided(),
            _ => false,
        }
    }
}

fn op_level(inst: Bytecode) -> u8 {
    use Bytecode::*;
    match inst {
        NOT => 13,
        POW => 12,
        MUL | DIV | MOD => 11,
        ADD | SUB | CAT => 10,
        BSHL | BSHR => 9,
        GE | LE | GT | LT => 8,
        EQ | NEQ => 7,
        BAND => 6,
        BXOR => 5,
        BOR => 4,
        AND => 3,
        OR => 2,
        _ => 0,
    }
}

impl<X> IRNodeDouble<X> {
    pub fn level(&self) -> u8 {
        op_level(self.inst)
    }
}

//! One recursive instruction tree. An extension is local to its consumer.
//! Only the closed form has a wire codec.
use super::literal::*;
use super::{IRNodeArray, IRNodeBytecodes};
use crate::itr_err_fmt;
use crate::rt::{Bytecode, ItrErrCode, VmrtRes};
use std::convert::Infallible;

pub type VmIR = IR<Infallible>;

/// Semantics needed to compose a language-specific expression with VM nodes.
/// No wire encoding or code generation hook is exposed to extensions.
pub trait IRExtension {
    fn bytecode(&self) -> u8;
    fn return_value(&self) -> bool;
    fn print(&self) -> String;
    fn level(&self) -> u8 {
        0
    }
    fn subs(&self) -> usize {
        0
    }
    fn checkretval(&self) -> sys::Rerr {
        check_result(self.return_value(), self.bytecode())
    }
}

impl IRExtension for Infallible {
    fn bytecode(&self) -> u8 {
        match *self {}
    }
    fn return_value(&self) -> bool {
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

fn check_immediate(op: Bytecode, bytes: &[u8]) -> VmrtRes<()> {
    let fixed = usize::from(op.metadata().param);
    if bytes.len() < fixed || bytes.len() != fixed + op.payload_len(&bytes[..fixed]) {
        return itr_err_fmt!(
            ItrErrCode::InstParamsErr,
            "invalid immediate width for {:?}",
            op
        );
    }
    Ok(())
}

/// A payload bound to a single opcode. Only the generated, checked
/// constructors can form this type. Borrowing cannot replace the opcode.
#[derive(Clone, Debug)]
pub struct Operands<T, const OP: u8>(T);

impl<T, const OP: u8> std::ops::Deref for Operands<T, OP> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

macro_rules! define_ir {
    ($($inst:ident $shape:ident $(<$x:ident>)?;)+) => {
        #[allow(non_camel_case_types)]
        #[derive(Clone, Debug)]
        pub enum IR<X = Infallible> {
            $($inst(Operands<payload::$shape $(<$x>)?, {Bytecode::$inst as u8}>),)+
            IRBYTECODE(IRNodeBytecodes),
            IRLEAVE { depth: u8, value: Option<Box<Self>> },
            Ext(X),
        }

        impl<X> IR<X> {
            fn build(inst: Bytecode, payload: Builder<X>) -> VmrtRes<Self> {
                // Fixed-size immediates use u8 or [u8; 2]. The remaining
                // byte vectors must match the same bounds as the decoder.
                match &payload {
                    Builder::Params(n) => check_immediate(inst, &n.para)?,
                    Builder::ParamsSingle(n) => check_immediate(inst, &n.para)?,
                    _ => {}
                }
                match (inst, payload) {
                    $((Bytecode::$inst, Builder::$shape(n)) => Ok(Self::$inst(Operands(n))),)+
                    _ => itr_err_fmt!(ItrErrCode::InstInvalid, "invalid IR shape for {:?}", inst),
                }
            }

            pub fn view(&self) -> IRView<'_, X> {
                match self {
                    $(Self::$inst(n) => IRView::$shape(&n.0),)+
                    Self::IRBYTECODE(n) => IRView::Bytecodes(n),
                    Self::IRLEAVE { depth, value } => IRView::Leave { depth, value },
                    Self::Ext(x) => IRView::Ext(x),
                }
            }

            /// Move core operands out in the same order as for_each_child.
            pub fn into_children(self) -> Vec<Box<Self>> {
                match self {
                    $(Self::$inst(n) => Builder::$shape(n.0).into_children(),)+
                    Self::IRLEAVE { value, .. } => value.into_iter().collect(),
                    Self::IRBYTECODE(_) | Self::Ext(_) => Vec::new(),
                }
            }

            pub fn opcode(&self) -> Option<Bytecode> {
                match self {
                    $(Self::$inst(_) => Some(Bytecode::$inst),)+
                    Self::IRBYTECODE(_) => Some(Bytecode::IRBYTECODE),
                    Self::IRLEAVE { .. } => Some(Bytecode::IRLEAVE),
                    Self::Ext(_) => None,
                }
            }
        }
    };
}

macro_rules! builder {
    ($kind:ident, $ty:ty, $get:ident, [$($generic:ident)?], [$($method:ident)?]) => {
        impl<$($generic)?> $ty {
            pub fn try_into_ir<$($method)?>(self) -> VmrtRes<IR<X>> {
                IR::build(self.inst, Builder::$kind(self))
            }
            pub fn try_boxed<$($method)?>(self) -> VmrtRes<Box<IR<X>>> {
                self.try_into_ir().map(IR::boxed)
            }
            pub fn boxed<$($method)?>(self) -> Box<IR<X>> {
                IR::from(self).boxed()
            }
        }
        impl<X> From<$ty> for IR<X> {
            fn from(n: $ty) -> Self {
                n.try_into_ir().expect("opcode must match its IR operands")
            }
        }
        impl<X> IR<X> {
            pub fn $get(&self) -> Option<&$ty> {
                if let IRView::$kind(n) = self.view() {Some(n)} else {None}
            }
        }
    };
}

macro_rules! ir_shapes {
    (
        leaves { $( $leaf:ident $leaf_ty:ident $lg:ident ; )* }
        operators { $( $op:ident $ty:ident $get:ident
            $( [$para:ident : $immediate:ty] )? ($($sub:ident),+) ; )* }
    ) => {
        mod payload {
            use super::*;
            $(pub type $leaf = $leaf_ty;)*
            $(pub type $op<X> = $ty<X>;)*
            pub type Array<X> = IRNodeArray<X>;
        }

        // Transient input to the checked constructor, never a tree node.
        enum Builder<X> {
            $($leaf($leaf_ty),)*
            $($op($ty<X>),)*
            Array(IRNodeArray<X>),
        }

        impl<X> Builder<X> {
            fn into_children(self) -> Vec<Box<IR<X>>> {
                match self {
                    $(Self::$op(n) => vec![$(n.$sub),+],)*
                    Self::Array(n) => n.subs,
                    $(Self::$leaf(_) => Vec::new(),)*
                }
            }
        }

        /// Read-only projection for algorithms shared by a family of opcodes.
        pub enum IRView<'a, X = Infallible> {
            $($leaf(&'a $leaf_ty),)*
            $($op(&'a $ty<X>),)*
            Array(&'a IRNodeArray<X>),
            Bytecodes(&'a IRNodeBytecodes),
            Leave { depth: &'a u8, value: &'a Option<Box<IR<X>>> },
            Ext(&'a X),
        }

        $(builder!($leaf, $leaf_ty, $lg, [], [X]);)*
        $(
            #[derive(Debug, Clone)]
            pub struct $ty<X = Infallible> {
                pub inst: Bytecode,
                $(pub $para: $immediate,)?
                $(pub $sub: Box<IR<X>>),+
            }
            builder!($op, $ty<X>, $get, [X], []);
            impl<X> $ty<X> {
                pub fn return_value(&self) -> bool { self.inst.return_value() }
                pub fn bytecode(&self) -> u8 { self.inst as u8 }
            }
        )*
        builder!(Array, IRNodeArray<X>, as_array, [X], []);

        impl<X> IR<X> {
            pub fn for_each_child<'a>(&'a self, mut f: impl FnMut(&'a Self)) {
                match self.view() {
                    $(IRView::$op(n) => { $(f(&n.$sub);)+ })*
                    IRView::Array(block) => for item in &block.subs { f(item) },
                    IRView::Leave { value: Some(n), .. } => f(n),
                    IRView::Leave { value: None, .. } | IRView::Ext(_) | IRView::Bytecodes(_) $(| IRView::$leaf(_))* => (),
                }
            }

            pub fn try_map_children<Y, E>(&self,
                mut child: impl FnMut(&Self) -> Result<IR<Y>, E>,
                ext: impl FnOnce(&X) -> Result<IR<Y>, E>
            ) -> Result<IR<Y>, E> {
                Ok(match self.view() {
                    $(IRView::$leaf(n) => n.clone().into(),)*
                    $(IRView::$op(n) => $ty {
                        inst: n.inst,
                        $($para: n.$para.clone(),)?
                        $($sub: child(&n.$sub)?.boxed(),)+
                    }.into(),)*
                    IRView::Array(n) => IRNodeArray {
                        inst: n.inst,
                        subs: n.subs.iter().map(|s| child(s).map(IR::boxed)).collect::<Result<_, E>>()?,
                    }.into(),
                    IRView::Bytecodes(n) => IR::IRBYTECODE(n.clone()),
                    IRView::Leave { depth, value } => IR::IRLEAVE {
                        depth: *depth, value: value.as_deref().map(child).transpose()?.map(IR::boxed)
                    },
                    IRView::Ext(x) => ext(x)?,
                })
            }
        }
    };
}

impl<X> From<IRNodeBytecodes> for IR<X> {
    fn from(n: IRNodeBytecodes) -> Self {
        Self::IRBYTECODE(n)
    }
}
impl IRNodeBytecodes {
    pub fn boxed<X>(self) -> Box<IR<X>> {
        IR::IRBYTECODE(self).boxed()
    }
}

impl<X> IR<X> {
    pub fn as_bytecodes(&self) -> Option<&IRNodeBytecodes> {
        if let Self::IRBYTECODE(n) = self {
            Some(n)
        } else {
            None
        }
    }
    pub fn as_array_mut(&mut self) -> Option<&mut Vec<Box<Self>>> {
        match self {
            Self::IRBLOCK(n) => Some(&mut n.0.subs),
            Self::IRBLOCKR(n) => Some(&mut n.0.subs),
            Self::IRLIST(n) => Some(&mut n.0.subs),
            Self::IRLISTR(n) => Some(&mut n.0.subs),
            _ => None,
        }
    }
    pub fn into_array(self) -> Option<IRNodeArray<X>> {
        match self {
            Self::IRBLOCK(n) => Some(n.0),
            Self::IRBLOCKR(n) => Some(n.0),
            Self::IRLIST(n) => Some(n.0),
            Self::IRLISTR(n) => Some(n.0),
            _ => None,
        }
    }

    /// Fixed immediate bytes, including length-prefixed buffer payloads.
    /// Container counts, embedded bytecode and IRLEAVE use dedicated fields.
    pub fn operands(&self) -> &[u8] {
        match self.view() {
            IRView::Param1(n) => std::slice::from_ref(&n.para),
            IRView::Param2(n) => &n.para,
            IRView::Params(n) => &n.para,
            IRView::Param1Single(n) => std::slice::from_ref(&n.para),
            IRView::Param1Double(n) => std::slice::from_ref(&n.para),
            IRView::Param1Triple(n) => std::slice::from_ref(&n.para),
            IRView::Param1Quad(n) => std::slice::from_ref(&n.para),
            IRView::Param2Single(n) => &n.para,
            IRView::ParamsSingle(n) => &n.para,
            _ => &[],
        }
    }
}

impl<X: IRExtension> IR<X> {
    pub fn bytecode(&self) -> u8 {
        match self {
            Self::Ext(x) => x.bytecode(),
            _ => self.opcode().unwrap() as u8,
        }
    }

    pub fn return_value(&self) -> bool {
        match self.view() {
            IRView::Ext(x) => x.return_value(),
            IRView::Array(n) => n.return_value(),
            _ => self.opcode().unwrap().return_value(),
        }
    }
}
ir_shapes! {
    leaves {
        Leaf IRNodeLeaf as_leaf;
        Param1 IRNodeParam1 as_param1;
        Param2 IRNodeParam2 as_param2;
        Params IRNodeParams as_params;
    }
    operators {
        Single IRNodeSingle as_single (subx);
        Double IRNodeDouble as_double (subx,suby);
        Triple IRNodeTriple as_triple (subx,suby,subz);
        Quad IRNodeQuad as_quad (subx,suby,subz,subw);
        Quint IRNodeQuint as_quint (suba,subb,subc,subd,sube);
        Param1Single IRNodeParam1Single as_param1_single [para:u8] (subx);
        Param1Double IRNodeParam1Double as_param1_double [para:u8] (subx,suby);
        Param1Triple IRNodeParam1Triple as_param1_triple [para:u8] (subx,suby,subz);
        Param1Quad IRNodeParam1Quad as_param1_quad [para:u8] (subx,suby,subz,subw);
        Param2Single IRNodeParam2Single as_param2_single [para:[u8;2]] (subx);
        ParamsSingle IRNodeParamsSingle as_params_single [para:Vec<u8>] (subx);
    }
}

crate::rt::bytecode::with_ir_opcodes!(define_ir);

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

            _ => self.as_double().map_or(0, IRNodeDouble::level),
        }
    }
    pub fn checkretval(&self) -> sys::Rerr {
        if let Self::Ext(x) = self {
            return x.checkretval();
        }
        check_result(self.return_value(), self.bytecode())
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

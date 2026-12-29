//! Encode and decode call targets, effects and selectors in their long and short forms.

use super::{
    checked_func_sign, itr_err_code, itr_err_fmt, Bytecode, CallSpec, CallTarget, EffectMode,
    FnSign, ItrErrCode, VmrtRes, FN_SIGN_WIDTH,
};

pub const CALL_BODY_WIDTH: usize = 6;
pub const SPLICE_BODY_WIDTH: usize = 5;

const CALL_TARGET_MASK: u8 = 0b0000_0111;
const CALL_EFFECT_MASK: u8 = 0b0001_1000;
const CALL_RESERVED_MASK: u8 = 0b1110_0000;
const SHORT_CALL_BODY_WIDTH: usize = FN_SIGN_WIDTH;
const SHORT_LIB_CALL_BODY_WIDTH: usize = 1 + FN_SIGN_WIDTH;

fn decode_call_target(tag: u8, arg: u8) -> VmrtRes<CallTarget> {
    Ok(match tag {
        0..=3 => {
            if arg != 0 {
                return itr_err_code!(ItrErrCode::CallInvalid);
            }
            match tag {
                0 => CallTarget::This,
                1 => CallTarget::Self_,
                2 => CallTarget::Upper,
                3 => CallTarget::Super,
                _ => unreachable!(),
            }
        }
        4 => CallTarget::Ext(arg),
        5 => CallTarget::Use(arg),
        _ => return itr_err_code!(ItrErrCode::CallInvalid),
    })
}

fn decode_short_call_body(s: &[u8], target: CallTarget, effect: EffectMode) -> VmrtRes<CallSpec> {
    if s.len() != SHORT_CALL_BODY_WIDTH {
        return itr_err_fmt!(ItrErrCode::CastParamFail, "call shortcut body size invalid");
    }
    Ok(CallSpec::invoke(target, effect, checked_func_sign(s)?))
}

fn decode_short_indexed_call_body(
    s: &[u8],
    effect: EffectMode,
    target: fn(u8) -> CallTarget,
) -> VmrtRes<CallSpec> {
    if s.len() != SHORT_LIB_CALL_BODY_WIDTH {
        return itr_err_fmt!(ItrErrCode::CastParamFail, "call shortcut body size invalid");
    }
    Ok(CallSpec::invoke(
        target(s[0]),
        effect,
        checked_func_sign(&s[1..])?,
    ))
}

pub fn decode_call_body(s: &[u8]) -> VmrtRes<CallSpec> {
    if s.len() != CALL_BODY_WIDTH {
        return itr_err_fmt!(ItrErrCode::CastParamFail, "call body size invalid");
    }
    let flags = s[0];
    if flags & CALL_RESERVED_MASK != 0 {
        return itr_err_code!(ItrErrCode::CallInvalid);
    }
    let effect = match (flags & CALL_EFFECT_MASK) >> 3 {
        0 => EffectMode::Edit,
        1 => EffectMode::View,
        2 => EffectMode::Pure,
        _ => return itr_err_code!(ItrErrCode::CallInvalid),
    };
    let call = CallSpec::invoke(
        decode_call_target(flags & CALL_TARGET_MASK, s[1])?,
        effect,
        checked_func_sign(&s[2..6])?,
    );
    Ok(call)
}

pub fn decode_splice_body(s: &[u8]) -> VmrtRes<CallSpec> {
    if s.len() != SPLICE_BODY_WIDTH {
        return itr_err_fmt!(ItrErrCode::CastParamFail, "splice body size invalid");
    }
    Ok(CallSpec::splice(s[0], checked_func_sign(&s[1..])?))
}

fn encode_call_target(target: CallTarget) -> (u8, u8) {
    match target {
        CallTarget::This => (0, 0),
        CallTarget::Self_ => (1, 0),
        CallTarget::Upper => (2, 0),
        CallTarget::Super => (3, 0),
        CallTarget::Ext(idx) => (4, idx),
        CallTarget::Use(idx) => (5, idx),
    }
}

fn encode_short_call_body(selector: FnSign) -> Vec<u8> {
    selector.to_vec()
}

fn encode_short_lib_call_body(lib: u8, selector: FnSign) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + FN_SIGN_WIDTH);
    out.push(lib);
    out.extend_from_slice(&selector);
    out
}

/// Old `encode_call_body`: the 6-byte `CALL` body.
pub fn encode_call_body(
    target: CallTarget,
    effect: EffectMode,
    selector: FnSign,
) -> [u8; CALL_BODY_WIDTH] {
    let (tag, arg) = encode_call_target(target);
    let mut out = [0u8; CALL_BODY_WIDTH];
    out[0] = tag
        | match effect {
            EffectMode::Edit => 0,
            EffectMode::View => 0b0000_1000,
            EffectMode::Pure => 0b0001_0000,
        };
    out[1] = arg;
    out[2..6].copy_from_slice(&selector);
    out
}

/// Old `encode_splice_body`: the 5-byte `CODE_CALL` body.
pub fn encode_splice_body(lib: u8, selector: FnSign) -> [u8; SPLICE_BODY_WIDTH] {
    let mut out = [0u8; SPLICE_BODY_WIDTH];
    out[0] = lib;
    out[1..].copy_from_slice(&selector);
    out
}

/// Old `encode_user_call_site`: choose the shortest call instruction for a
/// resolved `CallSpec` and encode its parameter body.
pub fn encode_user_call_site(call: CallSpec) -> (Bytecode, Vec<u8>) {
    match call {
        CallSpec::Splice { lib, selector } => (
            Bytecode::CODE_CALL,
            encode_splice_body(lib, selector).to_vec(),
        ),
        CallSpec::Invoke {
            target,
            effect,
            selector,
        } => match (target, effect) {
            (CallTarget::This, EffectMode::Edit) => {
                (Bytecode::CALLTHIS, encode_short_call_body(selector))
            }
            (CallTarget::Self_, EffectMode::Edit) => {
                (Bytecode::CALLSELF, encode_short_call_body(selector))
            }
            (CallTarget::Super, EffectMode::Edit) => {
                (Bytecode::CALLSUPER, encode_short_call_body(selector))
            }
            (CallTarget::Self_, EffectMode::View) => {
                (Bytecode::CALLSELFVIEW, encode_short_call_body(selector))
            }
            (CallTarget::Self_, EffectMode::Pure) => {
                (Bytecode::CALLSELFPURE, encode_short_call_body(selector))
            }
            (CallTarget::Ext(lib), EffectMode::Edit) => {
                (Bytecode::CALLEXT, encode_short_lib_call_body(lib, selector))
            }
            (CallTarget::Ext(lib), EffectMode::View) => (
                Bytecode::CALLEXTVIEW,
                encode_short_lib_call_body(lib, selector),
            ),
            (CallTarget::Use(lib), EffectMode::View) => (
                Bytecode::CALLUSEVIEW,
                encode_short_lib_call_body(lib, selector),
            ),
            (CallTarget::Use(lib), EffectMode::Pure) => (
                Bytecode::CALLUSEPURE,
                encode_short_lib_call_body(lib, selector),
            ),
            _ => (
                Bytecode::CALL,
                encode_call_body(target, effect, selector).to_vec(),
            ),
        },
    }
}

/// Decode any user-call instruction body (old `decode_user_call_site`).
pub fn decode_user_call_site(inst: Bytecode, s: &[u8]) -> VmrtRes<CallSpec> {
    match inst {
        Bytecode::CODE_CALL => decode_splice_body(s),
        Bytecode::CALL => decode_call_body(s),
        Bytecode::CALLEXT => decode_short_indexed_call_body(s, EffectMode::Edit, CallTarget::Ext),
        Bytecode::CALLEXTVIEW => {
            decode_short_indexed_call_body(s, EffectMode::View, CallTarget::Ext)
        }
        Bytecode::CALLUSEVIEW => {
            decode_short_indexed_call_body(s, EffectMode::View, CallTarget::Use)
        }
        Bytecode::CALLUSEPURE => {
            decode_short_indexed_call_body(s, EffectMode::Pure, CallTarget::Use)
        }
        Bytecode::CALLTHIS => decode_short_call_body(s, CallTarget::This, EffectMode::Edit),
        Bytecode::CALLSELF => decode_short_call_body(s, CallTarget::Self_, EffectMode::Edit),
        Bytecode::CALLSUPER => decode_short_call_body(s, CallTarget::Super, EffectMode::Edit),
        Bytecode::CALLSELFVIEW => decode_short_call_body(s, CallTarget::Self_, EffectMode::View),
        Bytecode::CALLSELFPURE => decode_short_call_body(s, CallTarget::Self_, EffectMode::Pure),
        _ => itr_err_code!(ItrErrCode::CallInvalid),
    }
}

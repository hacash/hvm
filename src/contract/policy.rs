//! Runtime call policy shared by admission, resolution and frame dispatch.
use crate::rt::{CallSpec, CallTarget, EffectMode};

pub(crate) fn callee_effect(call: &CallSpec, current: EffectMode) -> EffectMode {
    match call {
        CallSpec::Invoke { effect, .. } => *effect,
        CallSpec::Splice { .. } => current,
    }
}

pub(crate) fn switches_context(call: &CallSpec) -> bool {
    matches!(
        call,
        CallSpec::Invoke {
            target: CallTarget::Ext(_),
            ..
        }
    )
}

pub(super) fn requires_external_visibility(call: &CallSpec) -> bool {
    switches_context(call)
        && matches!(
            call,
            CallSpec::Invoke {
                effect: EffectMode::Edit,
                ..
            }
        )
}

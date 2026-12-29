//! Enforce read and write permissions for each execution mode.

use vmwire::rt::callsite::EffectMode;
use vmwire::rt::{itr_err_code, ItrErrCode};

pub(super) fn check_read(effect: EffectMode) -> vmwire::rt::VmrtRes<()> {
    if effect == EffectMode::Pure {
        return itr_err_code!(ItrErrCode::InstDisabled);
    }
    Ok(())
}

pub(super) fn check_write(effect: EffectMode) -> vmwire::rt::VmrtRes<()> {
    if matches!(effect, EffectMode::Pure | EffectMode::View) {
        return itr_err_code!(ItrErrCode::InstDisabled);
    }
    Ok(())
}

//! Resolve ACTION, ACTVIEW and ACTENV through the chain bridge and process transfer
//! hooks.

use crate::frame::Frame;
use crate::gas::{GasExtra, StepGas};
use crate::hosts::ExtPolicy;
use crate::hosts::{action_spec, map_action_error, map_host_fault, missing_action};
use crate::machine::VmEntry;
use crate::rt::{itr_err_code, itr_err_fmt, Bytecode, EntryKind, ItrErrCode, SpaceCap, Value};
use vmwire::rt::callsite::EffectMode;

pub(super) fn execute(
    inst: Bytecode,
    host: &mut VmEntry<'_>,
    frame: &mut Frame,
    cap: &SpaceCap,
    gst: &GasExtra,
    step_gas: &mut StepGas,
) -> vmwire::rt::VmrtErr {
    use Bytecode::*;
    match inst {
        ACTION | ACTVIEW | ACTENV => {
            let id = frame.work.read_u8(&frame.code)?;
            if frame.exec.effect == EffectMode::Pure {
                return itr_err_fmt!(
                    ItrErrCode::ActDisabled,
                    "{inst:?} not supported in pure call"
                );
            }
            let kind = u16::from_be_bytes([inst as u8, id]);
            {
                let spec = action_spec(host.bridge(), inst, id)?
                    .ok_or_else(|| missing_action(inst, id))?;
                let allowed = match spec.policy {
                    ExtPolicy::Any | ExtPolicy::ViewOnly => true,
                    ExtPolicy::EditOnly => frame.exec.effect == EffectMode::Edit,
                    ExtPolicy::TopOnly => {
                        frame.exec.entry == EntryKind::Main
                            && frame.exec.effect == EffectMode::Edit
                            && frame.exec.is_outer_entry()
                    }
                };
                if !allowed {
                    return itr_err_fmt!(
                        ItrErrCode::ActDisabled,
                        "action not supported in current call context"
                    );
                }
                let consumes_body = !matches!(inst, ACTENV);
                let produces_value = matches!(inst, ACTVIEW | ACTENV);
                let mut body = Vec::new();
                if consumes_body {
                    let tos = frame.work.peek()?;
                    if let Value::Compo(c) = tos {
                        if c.is_list() {
                            let len = c.len().unwrap_or(0);
                            step_gas.resource(gst.compo_items_read(len));
                        }
                    }
                    body = tos.extract_call_data(cap)?;
                    step_gas.resource(gst.act_bytes(body.len()));
                }
                #[cfg(all(test, feature = "builtin"))]
                let host_frame = crate::hosts::HostFrame {
                    context_addr: frame.bindings.context_addr,
                    this_contract: frame.bindings.this_contract,
                    code_contract: frame.bindings.code_contract,
                    exec: frame.exec,
                };
                let (bridge, ledger) = host.action_parts();
                let out = bridge
                    .ext_call(
                        ledger,
                        #[cfg(all(test, feature = "builtin"))]
                        &host_frame,
                        kind,
                        &body,
                    )
                    .map_err(|error| {
                        if let Some(diag) = host.diagnostics() {
                            diag.stage_host(kind, &error);
                        }
                        if inst == ACTION {
                            map_action_error(&error)
                        } else {
                            map_host_fault(&error)
                        }
                    })?;
                if let Some(op) = &out.op {
                    host.run_account_op(kind, op, frame.intent_state.current_scope())?;
                }
                step_gas.resource(i64::from(out.gas));
                if produces_value {
                    let resv =
                        Value::type_from(spec.ret, out.ret, &host.ledger().env().address_policy)?
                            .into_valid_with_cap(cap)?;
                    step_gas.resource(gst.act_bytes(resv.val_size()));
                    if consumes_body {
                        *frame.work.peek()? = resv;
                    } else {
                        frame.work.push(resv)?;
                    }
                } else {
                    frame.work.pop()?;
                }
            }
        }
        _ => return itr_err_code!(ItrErrCode::InstInvalid),
    }
    Ok(())
}

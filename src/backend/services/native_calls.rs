//! Marshal NTCTL, NTFUNC and NTENV arguments and charge for returned values.

use crate::frame::boundary;
use crate::frame::Frame;
use crate::gas::{GasExtra, StepGas};
use crate::machine::VmEntry;
use vmwire::rt::{itr_err_code, Bytecode, ItrErrCode, SpaceCap};

pub(super) fn execute(
    inst: Bytecode,
    host: &mut VmEntry<'_>,
    frame: &mut Frame,
    cap: &SpaceCap,
    gst: &GasExtra,
    step_gas: &mut StepGas,
) -> vmwire::rt::VmrtErr {
    use Bytecode::*;
    let (r, gas) = match inst {
        // native runtime control (VM-local side effects)
        NTCTL => {
            let nt_idx = frame.work.read_u8(&frame.code)?;
            let argv = frame.work.pop()?.into_valid_with_cap(cap)?;
            crate::native::call_ntctl(
                frame.exec,
                cap,
                gst,
                &mut frame.bindings,
                &mut frame.intent_state,
                host.volatile(),
                nt_idx,
                argv,
            )?
        }
        // native func (pure computation, always allowed)
        NTFUNC => {
            let nt_idx = frame.work.read_u8(&frame.code)?;
            let argv = frame.work.pop()?.into_valid_with_cap(cap)?;
            boundary::check_vm_boundary_argv(&argv)?;
            match vmwire::rt::NativeFunc::argv_pack(nt_idx)? {
                vmwire::rt::NativeArgvPack::Concat => {
                    if let vmwire::rt::Value::Compo(c) = &argv {
                        if c.is_list() {
                            step_gas.resource(gst.compo_items_read(c.len().unwrap_or(0)));
                        }
                    }
                    let raw = argv.extract_call_data(cap)?;
                    step_gas.resource(gst.nt_bytes(raw.len()));
                    crate::native::call_ntfunc(vmwire::rt::NativeFnEnv::new(cap,&host.ledger().env().address_policy), nt_idx, &raw)?
                }
                vmwire::rt::NativeArgvPack::Packed => {
                    step_gas.resource(gst.nt_bytes(vmwire::rt::packed_payload_bytes(&argv)));
                    step_gas.resource(gst.compo_items_read(vmwire::rt::packed_item_count(&argv)));
                    crate::native::call_ntfunc_packed(
                        vmwire::rt::NativeFnEnv::new(cap,&host.ledger().env().address_policy),
                        nt_idx,
                        argv,
                    )?
                }
            }
        }
        // native env (VM context read, forbidden in Pure mode)
        NTENV => {
            let nt_idx = frame.work.read_u8(&frame.code)?;
            crate::native::call_ntenv(frame.exec, &frame.bindings.context_addr, nt_idx)?
        }
        _ => return itr_err_code!(ItrErrCode::InstInvalid),
    };
    r.check_value_cap(cap)?;
    step_gas.resource(gst.nt_bytes(r.val_size()));
    step_gas.resource(gas);
    frame.work.push(r)?;
    Ok(())
}

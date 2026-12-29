//! Access transaction globals and per-contract memory, including MPATCH.

use super::{check_read, check_write};
use crate::frame::Frame;
use crate::gas::{GasExtra, StepGas};
use crate::machine::runtime::{volatile_check_put, volatile_key};
use crate::machine::VmEntry;
use vmwire::rt::{itr_err_code, itr_err_fmt, Bytecode, ItrErr, ItrErrCode, SpaceCap, Value};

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
        GPUT => {
            check_write(frame.exec.effect)?;
            let v = frame.work.pop()?;
            let k = frame.work.pop()?;
            let kbytes = volatile_check_put(&k, &v, cap, true, ItrErrCode::GlobalError)?;
            step_gas.resource(gst.stack_write(kbytes.len()));
            if matches!(v, Value::Nil) {
                host.volatile().globals.remove(&kbytes);
            } else {
                let vlen = v.val_size();
                let is_new = !host.volatile().globals.contains_key(&kbytes);
                step_gas.resource(gst.stack_write(vlen));
                if is_new {
                    step_gas.resource(gst.global_key_cost);
                }
                if is_new && host.volatile().globals.len() >= cap.global {
                    return itr_err_code!(ItrErrCode::OutOfGlobal);
                }
                host.volatile().globals.insert(kbytes, v);
            }
        }
        GGET => {
            check_read(frame.exec.effect)?;
            let k = frame.work.peek()?;
            let key = volatile_key(k, cap, ItrErrCode::GlobalError)?;
            let v = host
                .volatile()
                .globals
                .get(key.as_ref())
                .cloned()
                .unwrap_or(Value::Nil);
            let v = v.into_valid_with_cap(cap)?;
            step_gas.resource(gst.stack_copy(v.dup_size()));
            *k = v;
        }
        MPUT => {
            check_write(frame.exec.effect)?;
            let addr = frame.bindings.context_addr;
            let v = frame.work.pop()?;
            let k = frame.work.pop()?;
            let kbytes = volatile_check_put(&k, &v, cap, true, ItrErrCode::MemoryError)?;
            let klen = kbytes.len();
            step_gas.resource(gst.stack_write(klen));
            if matches!(v, Value::Nil) {
                host.volatile().memory.remove(&addr, &kbytes)?;
            } else {
                let vlen = v.val_size();
                let is_new = !host.volatile().memory.contains(&addr, &kbytes)?;
                step_gas.resource(gst.stack_write(vlen));
                if is_new {
                    step_gas.resource(gst.memory_key_cost);
                }
                host.volatile().memory.put_checked(&addr, kbytes, v, cap)?;
            }
        }
        MGET => {
            check_read(frame.exec.effect)?;
            let addr = frame.bindings.context_addr;
            let k = frame.work.peek()?;
            let key = volatile_key(k, cap, ItrErrCode::MemoryError)?;
            let v = host.volatile().memory.get(&addr, &key)?;
            let v = v.into_valid_with_cap(cap)?;
            step_gas.resource(gst.stack_copy(v.dup_size()));
            *k = v;
        }
        MONCE => {
            check_write(frame.exec.effect)?;
            let addr = frame.bindings.context_addr;
            let v = frame.work.pop()?;
            let k = frame.work.pop()?;
            let kbytes = volatile_check_put(&k, &v, cap, false, ItrErrCode::MemoryError)?;
            let klen = kbytes.len();
            let vlen = v.val_size();
            if host.volatile().memory.contains(&addr, &kbytes)? {
                return itr_err_fmt!(
                    ItrErrCode::MemoryKeyExists,
                    "memory_once key already initialized"
                );
            }
            step_gas.resource(gst.stack_write(klen));
            step_gas.resource(gst.stack_write(vlen));
            step_gas.resource(gst.memory_key_cost);
            host.volatile().memory.put_checked(&addr, kbytes, v, cap)?;
        }
        MTAKE => {
            check_write(frame.exec.effect)?;
            let addr = frame.bindings.context_addr;
            let k = frame.work.peek()?;
            let key = volatile_key(k, cap, ItrErrCode::MemoryError)?;
            let memory = &mut host.volatile().memory;
            let v = memory.get_ref(&addr, &key)?.unwrap_or(&Value::Nil);
            v.check_value_cap(cap)?;
            if v.is_nil() {
                return itr_err_fmt!(ItrErrCode::MemoryError, "memory take value not found");
            }
            step_gas.resource(gst.stack_copy(v.dup_size()));
            *k = memory.take(&addr, &key)?.unwrap_or(Value::Nil);
        }
        MPATCH => {
            check_write(frame.exec.effect)?;
            let patch_set = frame.work.pop()?.into_valid_with_cap(cap)?;
            let expected = frame.work.pop()?.into_valid_with_cap(cap)?;
            let patch_len = match &patch_set {
                Value::Bytes(b) => b.len(),
                _ => {
                    return itr_err_fmt!(
                        ItrErrCode::MemoryError,
                        "memory patch patch_set must be bytes"
                    )
                }
            };
            let expected_len = match &expected {
                Value::Bytes(b) => b.len(),
                _ => {
                    return itr_err_fmt!(
                        ItrErrCode::MemoryError,
                        "memory patch expected must be bytes"
                    )
                }
            };
            let addr = frame.bindings.context_addr;
            let k = frame.work.pop()?;
            let key = volatile_check_put(&k, &expected, cap, false, ItrErrCode::MemoryError)?;
            let klen = key.len();
            let old = host
                .volatile()
                .memory
                .get_ref(&addr, &key)?
                .unwrap_or(&Value::Nil);
            old.check_value_cap(cap)?;
            if matches!(old, Value::Nil) {
                return itr_err_fmt!(ItrErrCode::MemoryError, "memory patch key not found");
            }
            let Value::Bytes(old_b) = old else {
                return itr_err_fmt!(ItrErrCode::MemoryError, "memory patch value must be bytes");
            };
            let (final_bytes, digest) =
                crate::state::apply_patch_checked(old_b, &expected, &patch_set, cap, gst)
                    .map_err(memory_patch_err)?;
            let patched = Value::Bytes(final_bytes);
            crate::value_validation::validate_volatile_scalar_put(
                &patched,
                cap.value_size,
                ItrErrCode::MemoryError,
            )?;
            let work_len = expected_len
                .checked_add(patch_len)
                .and_then(|len| len.checked_add(patched.val_size()))
                .ok_or_else(|| {
                    ItrErr::new(ItrErrCode::GasError, "memory patch work length overflow")
                })?;
            step_gas.resource(gst.stack_write(klen));
            step_gas.resource(gst.stack_copy(old_b.len()));
            step_gas.resource(25 + gst.patch_bytes(work_len));
            step_gas.resource(gst.stack_write(patched.val_size()));
            host.volatile()
                .memory
                .put_checked(&addr, key, patched, cap)?;
            frame.work.push(Value::Bytes(digest))?;
        }

        _ => return itr_err_code!(ItrErrCode::InstInvalid),
    }
    Ok(())
}

fn memory_patch_err(e: ItrErr) -> ItrErr {
    let tip = match e.0 {
        ItrErrCode::StoragePatchExpected => "memory patch expected mismatch",
        ItrErrCode::StoragePatchInvalid => "memory patch_set invalid",
        _ => return e,
    };
    let msg = if e.1.is_empty() { tip.to_string() } else { e.1 };
    ItrErr(ItrErrCode::MemoryError, msg)
}

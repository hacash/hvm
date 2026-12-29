//! Read and write native byte encodings.

use super::arguments::{
    decode_exact, func_argv, func_bytes, func_list, func_u16, func_u64, func_u8, packed_single,
};
use field::Decode;
use field::Encode as _;
use field::{Address, Fold64};
use vmwire::rt::error::{ItrErr, ItrErrCode};
use vmwire::rt::value::{TupleItem, Value};
use vmwire::rt::{itr_err_fmt, NativeFnEnv, NativeFunc, VmrtRes};

pub(super) fn u64_to_fold64(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::u64_to_fold64;
    let num = func_u64(&packed_single(argv, cty)?, cty, "value")?;
    let fold = Fold64::from(num)
        .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?;
    Ok(Value::Bytes(fold.encode()))
}

pub(super) fn fold64_to_u64(env: NativeFnEnv<'_>, buf: &[u8]) -> VmrtRes<Value> {
    let _ = env;
    let fold: Fold64 = decode_exact(buf, "fold64_to_u64")?;
    Ok(Value::U64(fold.uint()))
}

pub(super) fn address_ptr(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::address_ptr;
    let idx = func_u8(&packed_single(argv, cty)?, cty, "index")?;
    let max = field::AddrOrPtr::MAX_INDEX;
    if idx > max {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "address_ptr param max {} but got {}",
            max,
            idx
        );
    }
    Ok(Value::U8(
        address_ptr_wire_byte(idx).expect("index was checked"),
    ))
}

fn address_ptr_wire_byte(index: u8) -> Option<u8> {
    (index <= field::AddrOrPtr::MAX_INDEX).then(|| field::AddrOrPtr::from_ptr(index).encode()[0])
}

const ADDR_SET_CAP: u64 = 200;

fn addr_set_ok_bytes(raw: &[u8], min: u64, max: u64, policy: &chain_policy::ChainPolicy) -> bool {
    if min > max || max > ADDR_SET_CAP || raw.len() % Address::SIZE != 0 {
        return false;
    }
    let n = (raw.len() / Address::SIZE) as u64;
    if n < min || n > max {
        return false;
    }
    let mut seen: Vec<Address> = Vec::with_capacity(n as usize);
    for chunk in raw.chunks(Address::SIZE) {
        let mut bytes = [0u8; Address::SIZE];
        bytes.copy_from_slice(chunk);
        let addr = Address::from(bytes);
        if !policy.is_signer(&addr) || policy.is_unknown(&addr) || seen.contains(&addr) {
            return false;
        }
        seen.push(addr);
    }
    true
}

pub(super) fn check_addr_set(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::check_addr_set;
    let args = func_argv(argv, cty)?;
    let raw = func_bytes(&args[0], cty, "raw")?;
    let min = func_u64(&args[1], cty, "min")?;
    let max = func_u64(&args[2], cty, "max")?;
    Ok(Value::Bool(addr_set_ok_bytes(&raw, min, max, env.policy)))
}

const SCAN_COUNT_MAX: u64 = 64;

fn ext_read<'a>(buf: &'a [u8], offset: u64, width: usize, name: &str) -> VmrtRes<&'a [u8]> {
    let Ok(start) = usize::try_from(offset) else {
        return itr_err_fmt!(ItrErrCode::NativeFuncError, "{} offset out of range", name);
    };
    let Some(end) = start.checked_add(width) else {
        return itr_err_fmt!(ItrErrCode::NativeFuncError, "{} range overflow", name);
    };
    buf.get(start..end).ok_or_else(|| {
        ItrErr::new(
            ItrErrCode::NativeFuncError,
            &format!("{} range out of bounds", name),
        )
    })
}

pub(super) fn buf_read_be(
    env: NativeFnEnv<'_>,
    argv: Value,
    cty: NativeFunc,
    width: usize,
) -> VmrtRes<Value> {
    let _ = env;
    let a = func_argv(argv, cty)?;
    let b = func_bytes(&a[0], cty, "buf")?;
    let off = func_u64(&a[1], cty, "offset")?;
    let raw = ext_read(&b, off, width, cty.name())?;
    Ok(match width {
        2 => Value::U16(u16::from_be_bytes(raw.try_into().expect("width checked"))),
        4 => Value::U32(u32::from_be_bytes(raw.try_into().expect("width checked"))),
        _ => Value::U64(u64::from_be_bytes(raw.try_into().expect("width checked"))),
    })
}

pub(super) fn buf_address(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::buf_address;
    let a = func_argv(argv, cty)?;
    let b = func_bytes(&a[0], cty, "buf")?;
    let off = func_u64(&a[1], cty, "offset")?;
    let raw: [u8; Address::SIZE] = ext_read(&b, off, Address::SIZE, cty.name())?
        .try_into()
        .unwrap();
    let (address, _) = Address::decode(&raw, env.policy.context())
        .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?;
    Ok(Value::Address(address))
}

pub(super) fn buf_scan_u32(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::buf_scan_u32;
    let a = func_argv(argv, cty)?;
    let buf = func_bytes(&a[0], cty, "buf")?;
    let start = func_u64(&a[1], cty, "start")?;
    let count = func_u64(&a[2], cty, "count")?;
    let stride = func_u64(&a[3], cty, "stride")?;
    let key = func_u64(&a[4], cty, "key")?;
    if key > u32::MAX as u64 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "buf_scan_u32 key does not fit u32"
        );
    }
    if stride < 4 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "buf_scan_u32 stride {} is below 4",
            stride
        );
    }
    if count > SCAN_COUNT_MAX {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "buf_scan_u32 count {} exceeds {}",
            count,
            SCAN_COUNT_MAX
        );
    }
    let found = if count == 0 {
        None
    } else {
        let Ok(start_usz) = usize::try_from(start) else {
            return itr_err_fmt!(
                ItrErrCode::NativeFuncError,
                "buf_scan_u32 start out of range"
            );
        };
        let Ok(stride_usz) = usize::try_from(stride) else {
            return itr_err_fmt!(
                ItrErrCode::NativeFuncError,
                "buf_scan_u32 stride out of range"
            );
        };
        let Some(span) = (count as usize).checked_mul(stride_usz) else {
            return itr_err_fmt!(ItrErrCode::NativeFuncError, "buf_scan_u32 window overflow");
        };
        let Some(end) = start_usz.checked_add(span) else {
            return itr_err_fmt!(ItrErrCode::NativeFuncError, "buf_scan_u32 window overflow");
        };
        if end > buf.len() {
            return itr_err_fmt!(
                ItrErrCode::NativeFuncError,
                "buf_scan_u32 window exceeds buffer"
            );
        }
        let needle = (key as u32).to_be_bytes();
        let mut hit = None;
        for i in 0..count as usize {
            let at = start_usz + i * stride_usz;
            if buf[at..at + 4] == needle {
                hit = Some(start + i as u64 * stride);
                break;
            }
        }
        hit
    };
    let (offset, ok) = match found {
        Some(at) => (at, true),
        None => (0, false),
    };
    Ok(Value::Tuple(TupleItem::new(vec![
        Value::U64(offset),
        Value::Bool(ok),
    ])?))
}

/// Canonical `patch_set` bytes. Count/overlap are checked here so encode
/// failures (insert too long) still surface as `NativeFuncError`, not storage codes.
fn encode_patches_bytes(records: &[(u16, u16, Vec<u8>)]) -> VmrtRes<Vec<u8>> {
    let recs: Vec<(u16, u16, &[u8])> = records
        .iter()
        .map(|(offset, delete_len, insert)| (*offset, *delete_len, insert.as_slice()))
        .collect();
    crate::state::patch::encode_patch_set(&recs)
        .map_err(|e| ItrErr(ItrErrCode::NativeFuncError, e.1))
}

fn patches_u16(v: &Value, label: &str) -> VmrtRes<u16> {
    func_u16(v, NativeFunc::patches, label)
}

fn patches_insert(v: &Value) -> VmrtRes<Vec<u8>> {
    let Some(bytes) = v.scalar_bytes() else {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "patches insert cannot serialize {:?}",
            v.ty()
        );
    };
    if bytes.len() > u16::MAX as usize {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "patches insert exceeds u16::MAX length"
        );
    }
    Ok(bytes)
}

pub(super) fn patches(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let items = func_list(argv, NativeFunc::patches)?;
    let len = items.len();
    if len % 3 != 0 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "patches list length {} is not a multiple of 3",
            len
        );
    }
    let count = len / 3;
    if !(1..=16).contains(&count) {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "patches count must be in 1..=16, got {}",
            count
        );
    }

    let mut records = Vec::with_capacity(count);
    let mut prev_offset: Option<u16> = None;
    let mut prev_delete: u16 = 0;
    for i in 0..count {
        let offset = patches_u16(&items[i * 3], "offset")?;
        let delete_len = patches_u16(&items[i * 3 + 1], "delete_len")?;
        let insert = patches_insert(&items[i * 3 + 2])?;
        if let Some(prev) = prev_offset {
            let prev_end = (prev as u32) + (prev_delete as u32);
            if (offset as u32) <= (prev as u32) || (offset as u32) < prev_end {
                return itr_err_fmt!(
                    ItrErrCode::NativeFuncError,
                    "patches offsets must be strictly increasing and non-overlapping"
                );
            }
        }
        prev_offset = Some(offset);
        prev_delete = delete_len;
        records.push((offset, delete_len, insert));
    }
    Ok(Value::Bytes(encode_patches_bytes(&records)?))
}

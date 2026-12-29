//! Parse flat key-value text under the configured VM limits.

use super::arguments::{func_argv, func_bytes, func_u8};
use super::ascii::{
    ascii_to_lower, ascii_ws, checked_value_output_len, class_byte_predicate, make_tuple,
    reject_unknown_bits, ASCII_ERR_DUP_KEY, ASCII_ERR_EMPTY, ASCII_ERR_FORMAT,
    ASCII_ERR_INVALID_CHAR, ASCII_ERR_OK, ASCII_ERR_SPACE_CAP,
};
use crate::frame::boundary;
use std::collections::BTreeMap;
use vmwire::rt::error::ItrErrCode;
use vmwire::rt::value::{CompoItem, Value};
use vmwire::rt::{itr_err_fmt, NativeFnEnv, NativeFunc, SpaceCap, VmrtRes};

pub(super) const KV_FLAG_ALLOW_OUTER_WS: u8 = 1 << 0;
pub(super) const KV_FLAG_ALLOW_INNER_WS: u8 = 1 << 1;
const KV_FLAG_ALLOW_EMPTY_DOC: u8 = 1 << 2;
pub(super) const KV_FLAG_QUOTED_VALUE: u8 = 1 << 3;
const KV_FLAG_LOWER_KEYS: u8 = 1 << 4;
const KV_FLAG_LOWER_VALUES: u8 = 1 << 5;
const KV_FLAG_ALL: u8 = KV_FLAG_ALLOW_OUTER_WS
    | KV_FLAG_ALLOW_INNER_WS
    | KV_FLAG_ALLOW_EMPTY_DOC
    | KV_FLAG_QUOTED_VALUE
    | KV_FLAG_LOWER_KEYS
    | KV_FLAG_LOWER_VALUES;

fn tuple_errno_map(errno: u16, map: BTreeMap<Vec<u8>, Value>) -> VmrtRes<Value> {
    let compo = CompoItem::new_map();
    compo.with_map_mut(|dst| {
        for (k, v) in map {
            dst.insert(k, v);
        }
        Ok(())
    })?;
    make_tuple(vec![Value::U16(errno), Value::Compo(compo)])
}

fn max_kv_map_payload_bytes(cap: &SpaceCap) -> Option<usize> {
    cap.compo_length.checked_mul(2)?.checked_mul(cap.value_size)
}

fn validate_kv_map_against_space_cap(
    cap: &SpaceCap,
    map: &BTreeMap<Vec<u8>, Value>,
) -> Option<u16> {
    if map.len() > cap.compo_length {
        return Some(ASCII_ERR_SPACE_CAP);
    }
    let max_total = max_kv_map_payload_bytes(cap);
    let mut total = 0usize;
    for (k, v) in map {
        let Value::Bytes(b) = v else {
            return Some(ASCII_ERR_SPACE_CAP);
        };
        if checked_value_output_len(cap, k.len()).is_err()
            || checked_value_output_len(cap, b.len()).is_err()
        {
            return Some(ASCII_ERR_SPACE_CAP);
        }
        let add = match k.len().checked_add(b.len()) {
            Some(x) => x,
            None => return Some(ASCII_ERR_SPACE_CAP),
        };
        total = match total.checked_add(add) {
            Some(x) => x,
            None => return Some(ASCII_ERR_SPACE_CAP),
        };
        if let Some(m) = max_total {
            if total > m {
                return Some(ASCII_ERR_SPACE_CAP);
            }
        }
    }
    None
}

fn tuple_errno_map_ok_kv(cap: &SpaceCap, map: BTreeMap<Vec<u8>, Value>) -> VmrtRes<Value> {
    if let Some(errno) = validate_kv_map_against_space_cap(cap, &map) {
        return tuple_errno_map(errno, BTreeMap::new());
    }
    let v = tuple_errno_map(ASCII_ERR_OK, map)?;
    boundary::check_container_cap(&v, cap)?;
    Ok(v)
}

fn lowercase_ascii_vec_in_place(buf: &mut [u8]) {
    for ch in buf {
        *ch = ascii_to_lower(*ch);
    }
}

fn parse_quoted_ascii_value(raw: &[u8], start: usize) -> Result<(Vec<u8>, usize), u16> {
    if raw.get(start) != Some(&b'"') {
        return Err(ASCII_ERR_FORMAT);
    }
    let mut i = start + 1;
    let mut out = Vec::new();
    while i < raw.len() {
        match raw[i] {
            b'"' => return Ok((out, i + 1)),
            b'\\' => {
                if i + 1 >= raw.len() {
                    return Err(ASCII_ERR_FORMAT);
                }
                match raw[i + 1] {
                    b'"' => out.push(b'"'),
                    b'\\' => out.push(b'\\'),
                    _ => return Err(ASCII_ERR_FORMAT),
                }
                i += 2;
            }
            b => {
                if !b.is_ascii() {
                    return Err(ASCII_ERR_INVALID_CHAR);
                }
                out.push(b);
                i += 1;
            }
        }
    }
    Err(ASCII_ERR_FORMAT)
}

pub(super) fn ascii_parse_flat_kv(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let cty = NativeFunc::ascii_parse_flat_kv;
    let args = func_argv(argv, cty)?;
    let open = func_u8(&args[0], cty, "open")?;
    let kv_sep = func_u8(&args[1], cty, "kv_sep")?;
    let pair_sep = func_u8(&args[2], cty, "pair_sep")?;
    let close = func_u8(&args[3], cty, "close")?;
    let key_class = func_u8(&args[4], cty, "key_class")?;
    let value_class = func_u8(&args[5], cty, "value_class")?;
    let flags = func_u8(&args[6], cty, "flags")?;
    let raw = func_bytes(&args[7], cty, "doc")?;
    parse_flat_kv_impl(
        env.cap,
        open,
        kv_sep,
        pair_sep,
        close,
        key_class,
        value_class,
        flags,
        &raw,
    )
}

fn parse_flat_kv_impl(
    cap: &SpaceCap,
    open: u8,
    kv_sep: u8,
    pair_sep: u8,
    close: u8,
    key_class: u8,
    value_class: u8,
    flags: u8,
    raw: &[u8],
) -> VmrtRes<Value> {
    reject_unknown_bits(flags, KV_FLAG_ALL, "kv flags")?;
    let key_ok = class_byte_predicate(key_class)?;
    let value_ok = class_byte_predicate(value_class)?;
    if open == 0 || kv_sep == 0 || pair_sep == 0 || close == 0 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "ascii_parse_flat_kv delimiters must be non-zero bytes"
        );
    }
    if open == kv_sep
        || open == pair_sep
        || open == close
        || kv_sep == pair_sep
        || kv_sep == close
        || pair_sep == close
    {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "ascii_parse_flat_kv delimiters must be distinct"
        );
    }
    let seps = [open, kv_sep, pair_sep, close];
    if seps.iter().any(|&s| key_ok(s) || value_ok(s)) {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "ascii_parse_flat_kv delimiters must not match key or value class"
        );
    }

    let allow_outer_ws = flags & KV_FLAG_ALLOW_OUTER_WS != 0;
    let allow_inner_ws = flags & KV_FLAG_ALLOW_INNER_WS != 0;
    let allow_empty_doc = flags & KV_FLAG_ALLOW_EMPTY_DOC != 0;
    let quoted_value = flags & KV_FLAG_QUOTED_VALUE != 0;
    let lower_keys = flags & KV_FLAG_LOWER_KEYS != 0;
    let lower_values = flags & KV_FLAG_LOWER_VALUES != 0;
    if allow_inner_ws && seps.iter().any(|&s| ascii_ws(s)) {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "ascii_parse_flat_kv inner-ws cannot use whitespace delimiters"
        );
    }

    let mut i = 0usize;
    if allow_outer_ws {
        while i < raw.len() && ascii_ws(raw[i]) {
            i += 1;
        }
    }
    if i >= raw.len() || raw[i] != open {
        return tuple_errno_map(ASCII_ERR_FORMAT, BTreeMap::new());
    }
    i += 1;

    let mut map = BTreeMap::<Vec<u8>, Value>::new();
    loop {
        if allow_inner_ws {
            while i < raw.len() && ascii_ws(raw[i]) {
                i += 1;
            }
        }
        if i >= raw.len() {
            return tuple_errno_map(ASCII_ERR_FORMAT, BTreeMap::new());
        }
        if raw[i] == close {
            i += 1;
            if allow_outer_ws {
                while i < raw.len() && ascii_ws(raw[i]) {
                    i += 1;
                }
            }
            if i != raw.len() {
                return tuple_errno_map(ASCII_ERR_FORMAT, BTreeMap::new());
            }
            if map.is_empty() && !allow_empty_doc {
                return tuple_errno_map(ASCII_ERR_EMPTY, BTreeMap::new());
            }
            return tuple_errno_map_ok_kv(cap, map);
        }

        let key_start = i;
        while i < raw.len() && key_ok(raw[i]) {
            i += 1;
        }
        if i == key_start {
            return tuple_errno_map(ASCII_ERR_INVALID_CHAR, BTreeMap::new());
        }
        let mut key = raw[key_start..i].to_vec();
        if lower_keys {
            lowercase_ascii_vec_in_place(&mut key);
        }

        if allow_inner_ws {
            while i < raw.len() && ascii_ws(raw[i]) {
                i += 1;
            }
        }
        if i >= raw.len() || raw[i] != kv_sep {
            return tuple_errno_map(ASCII_ERR_FORMAT, BTreeMap::new());
        }
        i += 1;

        if allow_inner_ws {
            while i < raw.len() && ascii_ws(raw[i]) {
                i += 1;
            }
        }

        let mut value = if quoted_value && i < raw.len() && raw[i] == b'"' {
            // Quoted payload may include delimiter bytes (the point of quoting)
            // but must still be ASCII. value_class applies only to unquoted tokens.
            match parse_quoted_ascii_value(raw, i) {
                Ok((v, next_i)) => {
                    i = next_i;
                    v
                }
                Err(errno) => return tuple_errno_map(errno, BTreeMap::new()),
            }
        } else {
            let value_start = i;
            while i < raw.len() && value_ok(raw[i]) {
                i += 1;
            }
            if i == value_start {
                return tuple_errno_map(ASCII_ERR_INVALID_CHAR, BTreeMap::new());
            }
            raw[value_start..i].to_vec()
        };
        if lower_values {
            lowercase_ascii_vec_in_place(&mut value);
        }

        if checked_value_output_len(cap, key.len()).is_err()
            || checked_value_output_len(cap, value.len()).is_err()
        {
            return tuple_errno_map(ASCII_ERR_SPACE_CAP, BTreeMap::new());
        }
        if map.contains_key(&key) {
            return tuple_errno_map(ASCII_ERR_DUP_KEY, BTreeMap::new());
        }
        if map.len() >= cap.compo_length {
            return tuple_errno_map(ASCII_ERR_SPACE_CAP, BTreeMap::new());
        }
        map.insert(key, Value::Bytes(value));

        if allow_inner_ws {
            while i < raw.len() && ascii_ws(raw[i]) {
                i += 1;
            }
        }
        if i >= raw.len() {
            return tuple_errno_map(ASCII_ERR_FORMAT, BTreeMap::new());
        }
        if raw[i] == pair_sep {
            i += 1;
            continue;
        }
        if raw[i] == close {
            i += 1;
            if allow_outer_ws {
                while i < raw.len() && ascii_ws(raw[i]) {
                    i += 1;
                }
            }
            if i != raw.len() {
                return tuple_errno_map(ASCII_ERR_FORMAT, BTreeMap::new());
            }
            return tuple_errno_map_ok_kv(cap, map);
        }
        return tuple_errno_map(ASCII_ERR_FORMAT, BTreeMap::new());
    }
}

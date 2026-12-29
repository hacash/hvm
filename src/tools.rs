//! Explicitly borrowed callbacks for a local sandbox. Transactions have no sandbox host.
use crate::rt::value::bytes_try_to_readable_string;
use crate::rt::Value;
use base::tx_view::LogEntry;
use field::Address;
use sys::ToHex;

pub trait ExternalLib {
    fn debug_logs(&self) -> bool {
        false
    }
    fn height(&self) -> u64;
    /// Claim only the library slots provided by this invocation.
    fn claims(&self, lib: u8) -> bool;
    fn external_call(
        &mut self,
        lib: u8,
        selector: [u8; 4],
        effect: u8,
        param: Value,
    ) -> sys::Ret<Value>;
    fn emit_log(&mut self, topic: &str, data: &[u8]);
}

fn quote(s: &str) -> String {
    // String serialization into a growable byte vector is infallible.
    serde_json::to_string(s).expect("string JSON encoding")
}

pub fn value_json(value: &Value) -> String {
    render_json(value, false)
}

pub fn value_debug_json(value: &Value) -> String {
    render_json(value, true)
}

fn render_json(value: &Value, debug: bool) -> String {
    let render = |value: &Value| render_json(value, debug);
    match value {
        Value::Nil => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::U8(n) => n.to_string(),
        Value::U16(n) => n.to_string(),
        Value::U32(n) => n.to_string(),
        Value::U64(n) => n.to_string(),
        Value::U128(n) => n.to_string(),
        Value::Bytes(b) if !debug => quote(&sys::to_readable_or_base64(b)),
        Value::Bytes(b) => match bytes_try_to_readable_string(b) {
            Some(s) => quote(&s),
            None => format!(r#"{{"$bytes_hex":"{}"}}"#, b.as_slice().to_hex()),
        },
        Value::Address(a) => quote(&a.to_readable()),
        Value::Handle(_) => r#"{"$handle":true}"#.to_owned(),
        Value::Tuple(a) => format!(
            r#"{{"$tuple":[{}]}}"#,
            a.as_slice()
                .iter()
                .map(render)
                .collect::<Vec<_>>()
                .join(",")
        ),
        Value::Compo(c) if c.is_list() => c
            .with_list(|items| {
                Ok(format!(
                    "[{}]",
                    items.iter().map(render).collect::<Vec<_>>().join(",")
                ))
            })
            .unwrap_or_else(|_| "null".to_owned()),
        Value::Compo(c) => c
            .with_map(|items| {
                let pairs = items
                    .iter()
                    .map(|(k, v)| {
                        let key = bytes_try_to_readable_string(k)?;
                        Some(format!("{}:{}", quote(&key), value_debug_json(v)))
                    })
                    .collect::<Option<Vec<_>>>();
                if let Some(pairs) = pairs {
                    return Ok(format!("{{{}}}", pairs.join(",")));
                }
                let pairs = items
                    .iter()
                    .map(|(k, v)| {
                        let readable = bytes_try_to_readable_string(k)
                            .filter(|_| debug)
                            .map(|s| format!(r#""key":{},"#, quote(&s)))
                            .unwrap_or_default();
                        format!(
                            r#"{{{}"key_hex":"{}","value":{}}}"#,
                            readable,
                            k.as_slice().to_hex(),
                            render(v)
                        )
                    })
                    .collect::<Vec<_>>();
                Ok(format!(r#"{{"$map":[{}]}}"#, pairs.join(",")))
            })
            .unwrap_or_else(|_| "null".to_owned()),
    }
}

pub(crate) fn debug_text_entry(addr: &Address, items: &[Value]) -> Option<LogEntry> {
    if !items
        .iter()
        .any(|v| matches!(v, Value::Tuple(_) | Value::Compo(_)))
    {
        return None;
    }
    let text = std::iter::once(addr.to_readable())
        .chain(items.iter().map(|v| match v {
            Value::Bytes(b) if !b.is_empty() && b.iter().all(|c| (0x20..0x7f).contains(c)) => {
                String::from_utf8_lossy(b).into_owned()
            }
            _ => value_json(v),
        }))
        .collect::<Vec<_>>()
        .join("\u{1f}");
    Some(LogEntry {
        topic: "vm-debug".to_owned(),
        data: text.into_bytes(),
    })
}

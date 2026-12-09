//! Schema-less protobuf codec with one JSON grammar for both directions.
//!
//! A message is a JSON object keyed by decimal field number. Values encode as:
//! integer → varint (negative as 10-byte two's complement), other number → double (I64),
//! bool → varint, string → LEN, object → nested message, array → repeated occurrences.
//! Typed objects pick another wire form: `{"$sint": n}`, `{"$varint": "u64"}`,
//! `{"$fixed64": n}`, `{"$sfixed64": n}`, `{"$double": f}`, `{"$fixed32": n}`,
//! `{"$sfixed32": n}`, `{"$float": f}`, `{"$bytes": "base64"}`, `{"$hex": "…"}`,
//! `{"$packed": [ints]}`; keys starting `$as_` are informational and ignored.
//!
//! [`decode`] emits the same grammar, so its output re-encodes to the same bytes.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value};

/// Highest protobuf field number.
pub const MAX_FIELD_NUMBER: u64 = 536_870_911;
const MAX_DEPTH: usize = 64;

const WT_VARINT: u8 = 0;
const WT_I64: u8 = 1;
const WT_LEN: u8 = 2;
const WT_I32: u8 = 5;

/// Encodes a field-number-keyed JSON object as protobuf bytes.
pub fn encode(v: &Value) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    encode_message(v, &mut out, 0)?;
    Ok(out)
}

fn encode_message(v: &Value, out: &mut Vec<u8>, depth: usize) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err(format!("message nesting deeper than {MAX_DEPTH}"));
    }
    let obj = v
        .as_object()
        .ok_or("a protobuf message must be a JSON object keyed by field number")?;
    for (k, val) in obj {
        let field = parse_field_key(k)?;
        match val {
            Value::Array(items) => {
                for item in items {
                    if item.is_array() {
                        return Err(format!("field {field}: nested arrays are not encodable"));
                    }
                    encode_field(field, item, out, depth)?;
                }
            }
            _ => encode_field(field, val, out, depth)?,
        }
    }
    Ok(())
}

fn parse_field_key(k: &str) -> Result<u64, String> {
    k.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| k.parse::<u64>().ok())
        .flatten()
        .filter(|n| (1..=MAX_FIELD_NUMBER).contains(n))
        .ok_or_else(|| format!("field key \"{k}\" is not a field number"))
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn put_tag(out: &mut Vec<u8>, field: u64, wire: u8) {
    put_varint(out, (field << 3) | u64::from(wire));
}

fn put_len(out: &mut Vec<u8>, field: u64, bytes: &[u8]) {
    put_tag(out, field, WT_LEN);
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// JSON integer as the u64 bit pattern of a varint (negative i64 as two's complement).
fn int_bits(n: &Value) -> Option<u64> {
    n.as_u64().or_else(|| n.as_i64().map(|i| i as u64))
}

fn encode_field(field: u64, val: &Value, out: &mut Vec<u8>, depth: usize) -> Result<(), String> {
    match val {
        Value::Null => Err(format!("field {field}: null is not encodable")),
        Value::Bool(b) => {
            put_tag(out, field, WT_VARINT);
            put_varint(out, u64::from(*b));
            Ok(())
        }
        Value::Number(_) => {
            if let Some(bits) = int_bits(val) {
                put_tag(out, field, WT_VARINT);
                put_varint(out, bits);
            } else {
                let f = val.as_f64().unwrap_or_default();
                put_tag(out, field, WT_I64);
                out.extend_from_slice(&f.to_le_bytes());
            }
            Ok(())
        }
        Value::String(s) => {
            put_len(out, field, s.as_bytes());
            Ok(())
        }
        Value::Array(_) => Err(format!("field {field}: nested arrays are not encodable")),
        Value::Object(o) => {
            if o.keys().any(|k| k.starts_with('$')) {
                return encode_typed(field, o, out);
            }
            let mut buf = Vec::new();
            encode_message(val, &mut buf, depth + 1)?;
            put_len(out, field, &buf);
            Ok(())
        }
    }
}

fn encode_typed(field: u64, o: &Map<String, Value>, out: &mut Vec<u8>) -> Result<(), String> {
    let mut typed = o.iter().filter(|(k, _)| !k.starts_with("$as_"));
    let (key, v) = match (typed.next(), typed.next()) {
        (Some(kv), None) if kv.0.starts_with('$') => kv,
        _ => {
            return Err(format!(
                "field {field}: a typed value needs exactly one $-key besides $as_* keys"
            ));
        }
    };
    let bad = |what: &str| format!("field {field}: {key} needs {what}");
    match key.as_str() {
        "$sint" => {
            let n = v.as_i64().ok_or_else(|| bad("an integer"))?;
            put_tag(out, field, WT_VARINT);
            put_varint(out, ((n << 1) ^ (n >> 63)) as u64);
        }
        "$varint" => {
            let n = match v {
                Value::String(s) => s.trim().parse::<u64>().ok(),
                _ => v.as_u64(),
            }
            .ok_or_else(|| bad("an unsigned 64-bit integer string"))?;
            put_tag(out, field, WT_VARINT);
            put_varint(out, n);
        }
        "$fixed64" => {
            let n = v.as_u64().ok_or_else(|| bad("an unsigned integer"))?;
            put_tag(out, field, WT_I64);
            out.extend_from_slice(&n.to_le_bytes());
        }
        "$sfixed64" => {
            let n = v.as_i64().ok_or_else(|| bad("an integer"))?;
            put_tag(out, field, WT_I64);
            out.extend_from_slice(&n.to_le_bytes());
        }
        "$double" => {
            let f = v.as_f64().ok_or_else(|| bad("a number"))?;
            put_tag(out, field, WT_I64);
            out.extend_from_slice(&f.to_le_bytes());
        }
        "$fixed32" => {
            let n = v
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| bad("an unsigned 32-bit integer"))?;
            put_tag(out, field, WT_I32);
            out.extend_from_slice(&n.to_le_bytes());
        }
        "$sfixed32" => {
            let n = v
                .as_i64()
                .and_then(|n| i32::try_from(n).ok())
                .ok_or_else(|| bad("a 32-bit integer"))?;
            put_tag(out, field, WT_I32);
            out.extend_from_slice(&n.to_le_bytes());
        }
        "$float" => {
            let f = v.as_f64().ok_or_else(|| bad("a number"))? as f32;
            put_tag(out, field, WT_I32);
            out.extend_from_slice(&f.to_le_bytes());
        }
        "$bytes" => {
            let b = v
                .as_str()
                .and_then(|s| STANDARD.decode(s.trim()).ok())
                .ok_or_else(|| bad("standard base64"))?;
            put_len(out, field, &b);
        }
        "$hex" => {
            let b = v
                .as_str()
                .and_then(|s| hex::decode(s.trim()).ok())
                .ok_or_else(|| bad("hex"))?;
            put_len(out, field, &b);
        }
        "$packed" => {
            let items = v.as_array().ok_or_else(|| bad("an array of integers"))?;
            let mut buf = Vec::new();
            for item in items {
                put_varint(
                    &mut buf,
                    int_bits(item).ok_or_else(|| bad("an array of integers"))?,
                );
            }
            put_len(out, field, &buf);
        }
        other => return Err(format!("field {field}: unknown typed key {other}")),
    }
    Ok(())
}

/// One record of a parsed message.
enum Record<'a> {
    Varint(u64),
    I64(u64),
    Len(&'a [u8]),
    I32(u32),
}

/// Parses every record of `buf`; on failure returns the offset of the bad record.
fn parse_records(buf: &[u8]) -> Result<Vec<(u64, Record<'_>)>, usize> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < buf.len() {
        let start = i;
        let tag = read_varint(buf, &mut i).ok_or(start)?;
        let field = tag >> 3;
        if !(1..=MAX_FIELD_NUMBER).contains(&field) {
            return Err(start);
        }
        let rec = match (tag & 7) as u8 {
            WT_VARINT => Record::Varint(read_varint(buf, &mut i).ok_or(start)?),
            WT_I64 => {
                let b: [u8; 8] = buf
                    .get(i..i + 8)
                    .ok_or(start)?
                    .try_into()
                    .map_err(|_| start)?;
                i += 8;
                Record::I64(u64::from_le_bytes(b))
            }
            WT_LEN => {
                let n =
                    usize::try_from(read_varint(buf, &mut i).ok_or(start)?).map_err(|_| start)?;
                let end = i.checked_add(n).ok_or(start)?;
                let b = buf.get(i..end).ok_or(start)?;
                i = end;
                Record::Len(b)
            }
            WT_I32 => {
                let b: [u8; 4] = buf
                    .get(i..i + 4)
                    .ok_or(start)?
                    .try_into()
                    .map_err(|_| start)?;
                i += 4;
                Record::I32(u32::from_le_bytes(b))
            }
            _ => return Err(start),
        };
        out.push((field, rec));
    }
    Ok(out)
}

fn read_varint(buf: &[u8], i: &mut usize) -> Option<u64> {
    let mut v: u64 = 0;
    for shift in 0..10 {
        let b = *buf.get(*i)?;
        *i += 1;
        if shift == 9 && b > 1 {
            return None;
        }
        v |= u64::from(b & 0x7f) << (shift * 7);
        if b < 0x80 {
            return Some(v);
        }
    }
    None
}

/// Decodes protobuf bytes into the JSON grammar of [`encode`], guessing LEN payloads:
/// empty → `""`, printable UTF-8 → string, a well-formed message → object, else `$bytes`.
pub fn decode(bytes: &[u8]) -> Result<Value, String> {
    let records = parse_records(bytes).map_err(|at| format!("malformed protobuf at byte {at}"))?;
    Ok(Value::Object(records_to_map(records, 0)))
}

fn records_to_map(records: Vec<(u64, Record<'_>)>, depth: usize) -> Map<String, Value> {
    let mut m = Map::new();
    for (field, rec) in records {
        let v = match rec {
            Record::Varint(n) => Value::from(n),
            Record::I64(n) => serde_json::json!({"$fixed64": n, "$as_double": f64::from_bits(n)}),
            Record::I32(n) => {
                serde_json::json!({"$fixed32": n, "$as_float": f64::from(f32::from_bits(n))})
            }
            Record::Len(b) => decode_len(b, depth),
        };
        match m.get_mut(&field.to_string()) {
            Some(Value::Array(items)) => items.push(v),
            Some(prev) => {
                let first = prev.take();
                *prev = Value::Array(vec![first, v]);
            }
            None => {
                m.insert(field.to_string(), v);
            }
        }
    }
    m
}

fn decode_len(b: &[u8], depth: usize) -> Value {
    if b.is_empty() {
        return Value::String(String::new());
    }
    if let Ok(s) = std::str::from_utf8(b)
        && s.chars()
            .all(|c| c >= ' ' || matches!(c, '\t' | '\n' | '\r'))
    {
        return Value::String(s.to_owned());
    }
    if depth + 1 < MAX_DEPTH
        && let Ok(records) = parse_records(b)
        && !records.is_empty()
    {
        return Value::Object(records_to_map(records, depth + 1));
    }
    serde_json::json!({ "$bytes": STANDARD.encode(b) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn round_trips_bytes() {
        let v = json!({"1":150,"2":"testing","3":{"1":-1},"4":[1,2],"5":{"$bytes":"AAE="}});
        let bytes = encode(&v).unwrap();
        let back = decode(&bytes).unwrap();
        assert_eq!(encode(&back).unwrap(), bytes);
        assert_eq!(back["1"], json!(150));
        assert_eq!(back["2"], json!("testing"));
        assert_eq!(back["3"]["1"], json!(u64::MAX));
        assert_eq!(back["4"], json!([1, 2]));
        assert_eq!(back["5"], json!({"$bytes": "AAE="}));
    }

    #[test]
    fn decodes_spec_example() {
        assert_eq!(decode(&[0x08, 0x96, 0x01]).unwrap(), json!({"1": 150}));
    }

    #[test]
    fn negative_varint_takes_ten_bytes() {
        let b = encode(&json!({"1": -1})).unwrap();
        assert_eq!(b.len(), 11);
        assert_eq!(b[10], 0x01);
    }

    #[test]
    fn typed_values() {
        let b =
            encode(&json!({"1": {"$sint": -1}, "2": {"$fixed32": 1, "$as_float": 0.0}})).unwrap();
        assert_eq!(b, [0x08, 0x01, 0x15, 1, 0, 0, 0]);
        let b = encode(&json!({"1": {"$packed": [1, 2, 150]}})).unwrap();
        assert_eq!(b, [0x0a, 0x04, 0x01, 0x02, 0x96, 0x01]);
        assert_eq!(
            decode(&[0x09, 1, 0, 0, 0, 0, 0, 0, 0]).unwrap()["1"]["$fixed64"],
            json!(1)
        );
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(
            decode(&[0x0a, 0x05, 0x61]).unwrap_err(),
            "malformed protobuf at byte 0"
        );
        assert!(decode(&[0x08]).is_err());
        assert!(decode(&[0x0b]).is_err(), "group wire type");
        assert_eq!(
            encode(&json!({"name": 1})).unwrap_err(),
            "field key \"name\" is not a field number"
        );
        assert!(encode(&json!({"0": 1})).is_err());
        assert!(encode(&json!({"1": null})).is_err());
    }
}

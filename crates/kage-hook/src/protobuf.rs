//! Schema-less protobuf codec with one JSON grammar for both directions.
//!
//! A message is a JSON object keyed by decimal field number. Values encode as:
//! integer → varint (negative as 10-byte two's complement), other number → double (I64),
//! bool → varint, string → LEN, object → nested message, array → repeated occurrences.
//! Typed objects pick another wire form: `{"$sint": n}`, `{"$varint": "u64"}`,
//! `{"$fixed64": n}`, `{"$sfixed64": n}`, `{"$double": f}`, `{"$fixed32": n}`,
//! `{"$sfixed32": n}`, `{"$float": f}`, `{"$bytes": "base64"}`, `{"$hex": "…"}`,
//! `{"$packed": [ints]}`; keys starting `$as_` are informational and ignored. `{"$fixed64": n}`
//! takes a negative `n` as its two's complement.
//!
//! [`decode`] emits the same grammar, so its output re-encodes to the same bytes.
//!
//! Hooks reach the codec as `protobuf_decode_raw(data)` (a map) and
//! `protobuf_encode_raw(message)` (a BLOB). Fields encode in map key order, as in `grpc.*` raw
//! mode; a BLOB value is a LEN field; an integer above `i64::MAX` reaches a script as the
//! negative INT with the same bits, and encodes back to them. Decoded output counts toward the
//! script limits (1 000 map entries), as `json_decode` output does.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rhai::{Array, Blob, Dynamic, Engine, ImmutableString};
use serde_json::{Map, Value};

use crate::stdlib::{Fallible, with_bytes};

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
            let n = int_bits(v).ok_or_else(|| bad("a 64-bit integer"))?;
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

/// Why [`parse_records`] or [`records_to_map`] stopped.
#[derive(Debug)]
enum ParseErr {
    /// A malformed record at this offset.
    At(usize),
    /// More records than the field budget allows.
    TooMany,
    /// More distinct field numbers in one message than the map entry limit allows.
    TooManyEntries,
}

/// Parses every record of `buf`, each charged against `left`.
fn parse_records<'a>(buf: &'a [u8], left: &mut usize) -> Result<Vec<(u64, Record<'a>)>, ParseErr> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < buf.len() {
        let start = i;
        let rec = parse_record(buf, &mut i).ok_or(ParseErr::At(start))?;
        if *left == 0 {
            return Err(ParseErr::TooMany);
        }
        *left -= 1;
        out.push(rec);
    }
    Ok(out)
}

/// The record at `*i`, advancing past it; `None` when it is malformed.
fn parse_record<'a>(buf: &'a [u8], i: &mut usize) -> Option<(u64, Record<'a>)> {
    let tag = read_varint(buf, i)?;
    let field = tag >> 3;
    if !(1..=MAX_FIELD_NUMBER).contains(&field) {
        return None;
    }
    let rec = match (tag & 7) as u8 {
        WT_VARINT => Record::Varint(read_varint(buf, i)?),
        WT_I64 => {
            let b: [u8; 8] = buf.get(*i..i.checked_add(8)?)?.try_into().ok()?;
            *i += 8;
            Record::I64(u64::from_le_bytes(b))
        }
        WT_LEN => {
            let n = usize::try_from(read_varint(buf, i)?).ok()?;
            let end = i.checked_add(n)?;
            let b = buf.get(*i..end)?;
            *i = end;
            Record::Len(b)
        }
        WT_I32 => {
            let b: [u8; 4] = buf.get(*i..i.checked_add(4)?)?.try_into().ok()?;
            *i += 4;
            Record::I32(u32::from_le_bytes(b))
        }
        _ => return None,
    };
    Some((field, rec))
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

/// Most fields `protobuf_decode_raw` decodes (all nesting levels).
pub(crate) const MAX_HOOK_FIELDS: usize = 16_384;

/// Decodes protobuf bytes into the JSON grammar of [`encode`], guessing LEN payloads:
/// empty → `""`, printable UTF-8 → string, a well-formed message → object, else `$bytes`.
pub fn decode(bytes: &[u8]) -> Result<Value, String> {
    decode_with_limits(bytes, usize::MAX, usize::MAX).map(Value::Object)
}

/// [`decode`] of at most `max` fields in all.
#[cfg(test)]
fn decode_bounded(bytes: &[u8], max: usize) -> Result<Map<String, Value>, String> {
    decode_with_limits(bytes, max, usize::MAX)
}

/// [`decode`] of at most `max_fields` fields in all and at most `max_entries` distinct keys per
/// message map.
fn decode_with_limits(
    bytes: &[u8],
    max_fields: usize,
    max_entries: usize,
) -> Result<Map<String, Value>, String> {
    let mut left = max_fields;
    let err = |e: ParseErr| match e {
        ParseErr::At(at) => format!("malformed protobuf at byte {at}"),
        ParseErr::TooMany => format!("more than {max_fields} protobuf fields"),
        ParseErr::TooManyEntries => format!("a map holds more than {max_entries} entries"),
    };
    let records = parse_records(bytes, &mut left).map_err(err)?;
    records_to_map(records, 0, &mut left, max_entries).map_err(err)
}

fn records_to_map(
    records: Vec<(u64, Record<'_>)>,
    depth: usize,
    left: &mut usize,
    max_entries: usize,
) -> Result<Map<String, Value>, ParseErr> {
    let mut m = Map::new();
    for (field, rec) in records {
        let v = match rec {
            Record::Varint(n) => Value::from(n),
            Record::I64(n) => serde_json::json!({"$fixed64": n, "$as_double": f64::from_bits(n)}),
            Record::I32(n) => {
                serde_json::json!({"$fixed32": n, "$as_float": f64::from(f32::from_bits(n))})
            }
            Record::Len(b) => decode_len(b, depth, left, max_entries)?,
        };
        let key = field.to_string();
        match m.get_mut(&key) {
            Some(Value::Array(items)) => items.push(v),
            Some(prev) => {
                let first = prev.take();
                *prev = Value::Array(vec![first, v]);
            }
            None => {
                if m.len() >= max_entries {
                    return Err(ParseErr::TooManyEntries);
                }
                m.insert(key, v);
            }
        }
    }
    Ok(m)
}

fn decode_len(
    b: &[u8],
    depth: usize,
    left: &mut usize,
    max_entries: usize,
) -> Result<Value, ParseErr> {
    if b.is_empty() {
        return Ok(Value::String(String::new()));
    }
    if let Ok(s) = std::str::from_utf8(b)
        && s.chars()
            .all(|c| c >= ' ' || matches!(c, '\t' | '\n' | '\r'))
    {
        return Ok(Value::String(s.to_owned()));
    }
    if depth + 1 < MAX_DEPTH {
        let saved = *left;
        match parse_records(b, left) {
            Ok(records) if !records.is_empty() => {
                return records_to_map(records, depth + 1, left, max_entries).map(Value::Object);
            }
            Ok(_) => {}
            Err(ParseErr::TooMany) => return Err(ParseErr::TooMany),
            Err(ParseErr::TooManyEntries) => return Err(ParseErr::TooManyEntries),
            // Not a message after all: the fields it charged come back.
            Err(ParseErr::At(_)) => *left = saved,
        }
    }
    Ok(serde_json::json!({ "$bytes": STANDARD.encode(b) }))
}

pub(crate) fn register(engine: &mut Engine) {
    engine
        .register_fn(
            "protobuf_decode_raw",
            |data: Dynamic| -> Fallible<rhai::Map> {
                let fields = with_bytes(&data, "protobuf_decode_raw", |b| {
                    decode_with_limits(b, MAX_HOOK_FIELDS, crate::stdlib::MAX_MAP_ENTRIES)
                })?
                .map_err(|e| format!("protobuf_decode_raw: {e}"))?;
                let map: rhai::Map = fields
                    .into_iter()
                    .map(|(k, v)| (k.into(), json_to_dynamic(v)))
                    .collect();
                let dyn_map = Dynamic::from_map(map);
                crate::stdlib::check_shape(&dyn_map, "protobuf_decode_raw")?;
                Ok(dyn_map.cast::<rhai::Map>())
            },
        )
        .register_fn(
            "protobuf_encode_raw",
            |message: rhai::Map| -> Fallible<Blob> {
                let mut budget = crate::engine::MAX_DATA_BYTES;
                let v = dynamic_to_json(&Dynamic::from_map(message), 0, &mut budget)?;
                crate::codec::capped(encode(&v).map_err(|e| format!("protobuf_encode_raw: {e}"))?)
            },
        );
}

/// Decoder output as a script value. Rhai's serde would turn an integer above `i64::MAX` into
/// a FLOAT that re-encodes as a double; here it keeps its bits as a negative INT.
fn json_to_dynamic(v: Value) -> Dynamic {
    match v {
        Value::Null => Dynamic::UNIT,
        Value::Bool(b) => b.into(),
        Value::Number(n) => match (n.as_i64(), n.as_u64()) {
            (Some(i), _) => i.into(),
            (None, Some(u)) => u.cast_signed().into(),
            (None, None) => n.as_f64().unwrap_or_default().into(),
        },
        Value::String(s) => s.into(),
        Value::Array(items) => {
            Dynamic::from_array(items.into_iter().map(json_to_dynamic).collect())
        }
        Value::Object(o) => Dynamic::from_map(
            o.into_iter()
                .map(|(k, v)| (k.into(), json_to_dynamic(v)))
                .collect(),
        ),
    }
}

/// A script value in the codec's grammar; a BLOB becomes `{"$bytes": …}`. `budget` bounds
/// the bytes of strings and BLOBs taken (a shared string counts each time it appears).
fn dynamic_to_json(v: &Dynamic, depth: usize, budget: &mut usize) -> Fallible<Value> {
    const F: &str = "protobuf_encode_raw";
    fn spend(budget: &mut usize, n: usize) -> Fallible<()> {
        *budget = budget.checked_sub(n).ok_or_else(|| {
            format!(
                "{F}: message exceeds {} bytes",
                crate::engine::MAX_DATA_BYTES
            )
        })?;
        Ok(())
    }
    // Bounds the recursion only; `encode` enforces the message depth. Each message level may
    // add a map and a repeated-field array, and a typed value one more map, so decoder output
    // always fits.
    const MAX_VALUE_DEPTH: usize = 2 * MAX_DEPTH + 2;
    if depth > MAX_VALUE_DEPTH {
        return Err(format!("{F}: maps and arrays nested deeper than {MAX_VALUE_DEPTH}").into());
    }
    if v.is_unit() {
        // The codec rejects null per field, naming the field.
        return Ok(Value::Null);
    }
    if let Ok(b) = v.as_bool() {
        return Ok(b.into());
    }
    if let Ok(n) = v.as_int() {
        return Ok(n.into());
    }
    if let Ok(f) = v.as_float() {
        return serde_json::Number::from_f64(f)
            .map(Value::Number)
            .ok_or_else(|| format!("{F}: {f} is not encodable").into());
    }
    if let Ok(c) = v.as_char() {
        return Ok(c.to_string().into());
    }
    if let Some(s) = v.read_lock::<ImmutableString>() {
        spend(budget, s.len())?;
        return Ok(s.as_str().into());
    }
    if let Some(b) = v.read_lock::<Blob>() {
        spend(budget, b.len())?;
        return Ok(serde_json::json!({ "$bytes": STANDARD.encode(&*b) }));
    }
    if let Some(items) = v.read_lock::<Array>() {
        spend(budget, items.len())?;
        return items
            .iter()
            .map(|item| dynamic_to_json(item, depth + 1, budget))
            .collect::<Fallible<Vec<_>>>()
            .map(Value::Array);
    }
    if let Some(m) = v.read_lock::<rhai::Map>() {
        spend(budget, m.len())?;
        let mut o = Map::new();
        for (k, item) in m.iter() {
            o.insert(k.to_string(), dynamic_to_json(item, depth + 1, budget)?);
        }
        return Ok(Value::Object(o));
    }
    Err(format!("{F}: cannot encode a {}", v.type_name()).into())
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
        assert_eq!(
            encode(&json!({"1": {"$fixed64": -1}})).unwrap(),
            [0x09, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
        );
    }

    #[test]
    fn hook_decode_is_bounded() {
        let b = [0x08u8, 0x00].repeat(20_000);
        assert_eq!(
            decode_bounded(&b, MAX_HOOK_FIELDS).unwrap_err(),
            "more than 16384 protobuf fields"
        );
        assert_eq!(decode(&b).unwrap()["1"].as_array().unwrap().len(), 20_000);
    }

    #[test]
    fn hook_decode_enforces_map_entries_and_check_shape() {
        // 1,001 distinct field numbers must exceed MAX_MAP_ENTRIES in protobuf_decode_raw,
        // while unbounded decode() still succeeds and 1,000 distinct fields succeed.
        let build_fields = |count: u64| {
            let mut buf = Vec::new();
            for f in 1..=count {
                put_tag(&mut buf, f, WT_VARINT);
                put_varint(&mut buf, 1);
            }
            buf
        };
        let ok_1000 = build_fields(crate::stdlib::MAX_MAP_ENTRIES as u64);
        assert!(
            crate::codec_api::run_recipe(&ok_1000, &json!(["protobuf_decode_raw"]), false).is_ok()
        );

        let too_many_keys = build_fields(crate::stdlib::MAX_MAP_ENTRIES as u64 + 1);
        assert_eq!(
            decode(&too_many_keys).unwrap().as_object().unwrap().len(),
            crate::stdlib::MAX_MAP_ENTRIES + 1
        );
        let err =
            crate::codec_api::run_recipe(&too_many_keys, &json!(["protobuf_decode_raw"]), false)
                .unwrap_err();
        assert!(err.contains("more than 1000 entries"), "{err}");

        // Nested message with > MAX_MAP_ENTRIES distinct keys also bails early.
        let mut nested = Vec::new();
        put_len(&mut nested, 1, &too_many_keys);
        let err = crate::codec_api::run_recipe(&nested, &json!(["protobuf_decode_raw"]), false)
            .unwrap_err();
        assert!(err.contains("more than 1000 entries"), "{err}");

        // 800 KiB raw binary LEN field expands to > 1 MiB as `$bytes` base64 -> check_shape rejects.
        let mut big_bin = Vec::new();
        put_len(&mut big_bin, 1, &vec![0xffu8; 800_000]);
        let err = crate::codec_api::run_recipe(&big_bin, &json!(["protobuf_decode_raw"]), false)
            .unwrap_err();
        assert!(err.contains("exceeds 1048576 bytes"), "{err}");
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

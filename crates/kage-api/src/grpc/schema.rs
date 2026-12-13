//! Descriptor-set loading, proto-like rendering and ProtoJSON encode/decode.

use std::collections::{BTreeSet, VecDeque};
use std::fmt::Write as _;

use base64::Engine;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use prost::Message;
pub use prost_reflect::DescriptorPool;
use prost_reflect::{
    Cardinality, DynamicMessage, EnumDescriptor, FieldDescriptor, Kind, MessageDescriptor,
    MethodDescriptor, SerializeOptions, ServiceDescriptor,
};
use prost_types::{FileDescriptorProto, FileDescriptorSet};
use serde_json::Value;

use super::reflection::build_pool;

/// Standard base64, padding optional (protobuf-es emits it either way).
const LENIENT_B64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Loads a schema from a binary `FileDescriptorSet` (`protoc -o`, `buf build -o`) or from text
/// whose non-empty lines are each a base64 `FileDescriptorProto` (protobuf-es `fileDesc("…")`
/// strings cut from a JS bundle, quotes optional).
pub fn pool_from_file(bytes: &[u8]) -> Result<DescriptorPool, String> {
    if let Some(files) = base64_lines(bytes) {
        return build_pool(files);
    }
    let set = FileDescriptorSet::decode(bytes).map_err(|e| {
        format!("not a FileDescriptorSet nor base64 FileDescriptorProto lines: {e}")
    })?;
    if set.file.is_empty() {
        return Err("descriptor set holds no files".into());
    }
    build_pool(set.file)
}

fn base64_lines(bytes: &[u8]) -> Option<Vec<FileDescriptorProto>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut files = Vec::new();
    for line in text.lines() {
        let line = line
            .trim()
            .trim_matches(|c| c == '"' || c == '\'' || c == '`');
        if line.is_empty() {
            continue;
        }
        let raw = LENIENT_B64.decode(line).ok()?;
        files.push(FileDescriptorProto::decode(raw.as_slice()).ok()?);
    }
    (!files.is_empty()).then_some(files)
}

/// What a symbol names.
enum Symbol {
    Service(ServiceDescriptor, Option<MethodDescriptor>),
    Message(MessageDescriptor),
    Enum(EnumDescriptor),
}

fn find(pool: &DescriptorPool, symbol: &str) -> Option<Symbol> {
    let s = symbol.trim().trim_start_matches(['/', '.']);
    if let Some((svc, m)) = s.split_once('/') {
        let svc = pool.get_service_by_name(svc)?;
        let method = svc.methods().find(|x| x.name() == m)?;
        return Some(Symbol::Service(svc, Some(method)));
    }
    if let Some(svc) = pool.get_service_by_name(s) {
        return Some(Symbol::Service(svc, None));
    }
    if let Some((svc, m)) = s.rsplit_once('.')
        && let Some(svc) = pool.get_service_by_name(svc)
        && let Some(method) = svc.methods().find(|x| x.name() == m)
    {
        return Some(Symbol::Service(svc.clone(), Some(method)));
    }
    if let Some(m) = pool.get_message_by_name(s) {
        return Some(Symbol::Message(m));
    }
    pool.get_enum_by_name(s).map(Symbol::Enum)
}

/// The services of `pool` with their methods (`pkg.Svc/Method`), by name, at most `cap`.
pub fn service_list(pool: &DescriptorPool, cap: usize) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = pool
        .services()
        .map(|s| {
            let methods = s
                .methods()
                .map(|m| format!("{}/{}", s.full_name(), m.name()))
                .collect();
            (s.full_name().to_owned(), methods)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.truncate(cap);
    out
}

/// Input and output message of `pkg.Svc/Method`, `/pkg.Svc/Method` or `pkg.Svc.Method`.
pub fn method(pool: &DescriptorPool, path: &str) -> Result<MethodDescriptor, String> {
    match find(pool, path) {
        Some(Symbol::Service(_, Some(m))) => Ok(m),
        _ => Err(format!("method {path} not found in the schema")),
    }
}

/// Renders `symbol` (service, method, message or enum) and every message and enum it reaches
/// as proto-like text.
pub fn render(pool: &DescriptorPool, symbol: &str) -> Result<String, String> {
    let found = find(pool, symbol).ok_or_else(|| format!("symbol {symbol} not found"))?;
    let mut out = String::new();
    let mut queue: VecDeque<Kind> = VecDeque::new();
    match found {
        Symbol::Service(svc, only) => {
            let _ = writeln!(out, "service {} {{", svc.full_name());
            for m in svc
                .methods()
                .filter(|m| only.as_ref().is_none_or(|o| o == m))
            {
                let _ = writeln!(
                    out,
                    "  rpc {}({}{}) returns ({}{});",
                    m.name(),
                    if m.is_client_streaming() {
                        "stream "
                    } else {
                        ""
                    },
                    m.input().full_name(),
                    if m.is_server_streaming() {
                        "stream "
                    } else {
                        ""
                    },
                    m.output().full_name(),
                );
                queue.push_back(Kind::Message(m.input()));
                queue.push_back(Kind::Message(m.output()));
            }
            out.push_str("}\n");
        }
        Symbol::Message(m) => queue.push_back(Kind::Message(m)),
        Symbol::Enum(e) => queue.push_back(Kind::Enum(e)),
    }
    let mut seen = BTreeSet::new();
    while let Some(kind) = queue.pop_front() {
        match kind {
            Kind::Message(m) => {
                if m.is_map_entry() || !seen.insert(m.full_name().to_owned()) {
                    continue;
                }
                render_message(&m, &mut out, &mut queue);
            }
            Kind::Enum(e) => {
                if !seen.insert(e.full_name().to_owned()) {
                    continue;
                }
                let _ = writeln!(out, "\nenum {} {{", e.full_name());
                for v in e.values() {
                    let _ = writeln!(out, "  {} = {};", v.name(), v.number());
                }
                out.push_str("}\n");
            }
            _ => {}
        }
    }
    Ok(out.trim_start().to_owned())
}

fn type_name(kind: &Kind) -> String {
    match kind {
        Kind::Double => "double".into(),
        Kind::Float => "float".into(),
        Kind::Int32 => "int32".into(),
        Kind::Int64 => "int64".into(),
        Kind::Uint32 => "uint32".into(),
        Kind::Uint64 => "uint64".into(),
        Kind::Sint32 => "sint32".into(),
        Kind::Sint64 => "sint64".into(),
        Kind::Fixed32 => "fixed32".into(),
        Kind::Fixed64 => "fixed64".into(),
        Kind::Sfixed32 => "sfixed32".into(),
        Kind::Sfixed64 => "sfixed64".into(),
        Kind::Bool => "bool".into(),
        Kind::String => "string".into(),
        Kind::Bytes => "bytes".into(),
        Kind::Message(m) => m.full_name().into(),
        Kind::Enum(e) => e.full_name().into(),
    }
}

fn field_line(f: &FieldDescriptor, indent: &str, queue: &mut VecDeque<Kind>) -> String {
    let kind = f.kind();
    let ty = if f.is_map() {
        let Kind::Message(entry) = &kind else {
            unreachable!("map fields are message-typed")
        };
        let (k, v) = (entry.map_entry_key_field(), entry.map_entry_value_field());
        queue.push_back(v.kind());
        format!("map<{}, {}>", type_name(&k.kind()), type_name(&v.kind()))
    } else {
        queue.push_back(kind.clone());
        let label = match f.cardinality() {
            Cardinality::Repeated => "repeated ",
            Cardinality::Required => "required ",
            Cardinality::Optional if f.field_descriptor_proto().proto3_optional() => "optional ",
            Cardinality::Optional => "",
        };
        format!("{label}{}", type_name(&kind))
    };
    format!("{indent}{ty} {} = {};\n", f.name(), f.number())
}

fn render_message(m: &MessageDescriptor, out: &mut String, queue: &mut VecDeque<Kind>) {
    let _ = writeln!(out, "\nmessage {} {{", m.full_name());
    let mut done_oneofs = BTreeSet::new();
    for f in m.fields() {
        match f.containing_oneof().filter(|o| !o.is_synthetic()) {
            Some(o) => {
                if !done_oneofs.insert(o.name().to_owned()) {
                    continue;
                }
                let _ = writeln!(out, "  oneof {} {{", o.name());
                for of in o.fields() {
                    out.push_str(&field_line(&of, "    ", queue));
                }
                out.push_str("  }\n");
            }
            None => out.push_str(&field_line(&f, "  ", queue)),
        }
    }
    out.push_str("}\n");
}

/// Encodes ProtoJSON `json` as message `msg_name`; unknown fields are errors.
pub fn encode_json(pool: &DescriptorPool, msg_name: &str, json: &Value) -> Result<Vec<u8>, String> {
    let desc = pool
        .get_message_by_name(msg_name.trim_start_matches('.'))
        .ok_or_else(|| format!("message {msg_name} not found"))?;
    let msg = DynamicMessage::deserialize(desc, json)
        .map_err(|e| format!("message does not match {msg_name}: {e}"))?;
    Ok(msg.encode_to_vec())
}

/// A message as JSON: ProtoJSON of `schema`'s message type, else the schema-less grammar of
/// [`kage_hook::protobuf`]; bytes that do not decode become `{"$error", "$hex"}` (first 256 bytes).
pub fn message_json(schema: Option<(&DescriptorPool, &str)>, bytes: &[u8]) -> Value {
    let decoded = match schema {
        Some((pool, name)) => decode_json(pool, name, bytes),
        None => kage_hook::protobuf::decode(bytes),
    };
    decoded.unwrap_or_else(
        |e| serde_json::json!({ "$error": e, "$hex": hex::encode(&bytes[..bytes.len().min(256)]) }),
    )
}

/// Decodes `bytes` as message `msg_name` into ProtoJSON (camelCase names, defaults included).
pub fn decode_json(pool: &DescriptorPool, msg_name: &str, bytes: &[u8]) -> Result<Value, String> {
    let desc = pool
        .get_message_by_name(msg_name.trim_start_matches('.'))
        .ok_or_else(|| format!("message {msg_name} not found"))?;
    let msg = DynamicMessage::decode(desc, bytes).map_err(|e| format!("decode {msg_name}: {e}"))?;
    msg.serialize_with_options(
        serde_json::value::Serializer,
        &SerializeOptions::new().skip_default_fields(false),
    )
    .map_err(|e| format!("serialize {msg_name}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use prost_types::field_descriptor_proto::{Label, Type};
    use prost_types::{DescriptorProto, FieldDescriptorProto};
    use serde_json::json;

    fn field(name: &str, number: i32, ty: Type, type_name: Option<&str>) -> FieldDescriptorProto {
        FieldDescriptorProto {
            name: Some(name.into()),
            number: Some(number),
            label: Some(Label::Optional as i32),
            r#type: Some(ty as i32),
            type_name: type_name.map(str::to_owned),
            ..FieldDescriptorProto::default()
        }
    }

    fn file(name: &str, message: DescriptorProto) -> FileDescriptorProto {
        FileDescriptorProto {
            name: Some(name.into()),
            package: Some("acme".into()),
            syntax: Some("proto3".into()),
            message_type: vec![message],
            ..FileDescriptorProto::default()
        }
    }

    #[test]
    fn base64_lines_without_imports_resolve_other_files_and_well_known_types() {
        // protobuf-es embeds descriptors without their `dependency` lists.
        let order = file(
            "acme/order.proto",
            DescriptorProto {
                name: Some("Order".into()),
                field: vec![
                    field(
                        "created_at",
                        1,
                        Type::Message,
                        Some(".google.protobuf.Timestamp"),
                    ),
                    field("item", 2, Type::Message, Some(".acme.Item")),
                ],
                ..DescriptorProto::default()
            },
        );
        let item = file(
            "acme/item.proto",
            DescriptorProto {
                name: Some("Item".into()),
                field: vec![field("sku", 1, Type::String, None)],
                ..DescriptorProto::default()
            },
        );
        let text = format!(
            "\"{}\"\n\n{}\n",
            STANDARD.encode(order.encode_to_vec()),
            STANDARD.encode(item.encode_to_vec())
        );
        let pool = pool_from_file(text.as_bytes()).expect("pool");
        let bytes = encode_json(
            &pool,
            "acme.Order",
            &json!({"createdAt": "1970-01-01T00:00:01Z", "item": {"sku": "x"}}),
        )
        .expect("encode");
        let back = decode_json(&pool, "acme.Order", &bytes).expect("decode");
        assert_eq!(
            back,
            json!({"createdAt": "1970-01-01T00:00:01Z", "item": {"sku": "x"}})
        );
    }
}

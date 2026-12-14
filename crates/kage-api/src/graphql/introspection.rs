//! Introspection with bypass variants, an SDL printer and a summary of interesting fields.

use std::fmt::Write as _;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{GqlTransport, Operation, build_request, send};
use crate::http::Transport;

/// graphql-js `getIntrospectionQuery()` with default options, `queryType { name }` form.
pub const FULL_QUERY: &str = "query IntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      ...FullType
    }
    directives {
      name
      description
      locations
      args {
        ...InputValue
      }
    }
  }
}

fragment FullType on __Type {
  kind
  name
  description
  fields(includeDeprecated: true) {
    name
    description
    args {
      ...InputValue
    }
    type {
      ...TypeRef
    }
    isDeprecated
    deprecationReason
  }
  inputFields {
    ...InputValue
  }
  interfaces {
    ...TypeRef
  }
  enumValues(includeDeprecated: true) {
    name
    description
    isDeprecated
    deprecationReason
  }
  possibleTypes {
    ...TypeRef
  }
}

fragment InputValue on __InputValue {
  name
  description
  type { ...TypeRef }
  defaultValue
}

fragment TypeRef on __Type {
  kind
  name
  ofType {
    kind
    name
    ofType {
      kind
      name
      ofType {
        kind
        name
        ofType {
          kind
          name
          ofType {
            kind
            name
            ofType {
              kind
              name
              ofType {
                kind
                name
                ofType {
                  kind
                  name
                  ofType {
                    kind
                    name
                  }
                }
              }
            }
          }
        }
      }
    }
  }
}
";

/// Smaller query for servers with depth or complexity limits.
pub const COMPACT_QUERY: &str = "{__schema{queryType{name}mutationType{name}subscriptionType{name}types{kind name fields{name args{name type{kind name ofType{kind name ofType{kind name}}}}type{kind name ofType{kind name ofType{kind name}}}}inputFields{name type{kind name ofType{kind name}}}enumValues{name}}}}";

/// Shows only whether introspection answers at all.
pub const PROBE_QUERY: &str = "{__schema{queryType{name}}}";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Schema {
    pub query_type: Option<NamedRef>,
    pub mutation_type: Option<NamedRef>,
    pub subscription_type: Option<NamedRef>,
    pub types: Vec<FullType>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NamedRef {
    pub name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FullType {
    pub kind: String,
    pub name: String,
    pub description: Option<String>,
    pub fields: Option<Vec<Field>>,
    pub input_fields: Option<Vec<InputValue>>,
    pub interfaces: Option<Vec<TypeRef>>,
    pub enum_values: Option<Vec<EnumValue>>,
    pub possible_types: Option<Vec<TypeRef>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Field {
    pub name: String,
    pub description: Option<String>,
    pub args: Option<Vec<InputValue>>,
    #[serde(rename = "type")]
    pub ty: TypeRef,
    pub is_deprecated: bool,
    pub deprecation_reason: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct InputValue {
    pub name: String,
    pub description: Option<String>,
    #[serde(rename = "type")]
    pub ty: TypeRef,
    pub default_value: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TypeRef {
    pub kind: String,
    pub name: Option<String>,
    pub of_type: Option<Box<TypeRef>>,
}

impl TypeRef {
    /// SDL form, e.g. `[User!]!`.
    pub fn sdl(&self) -> String {
        match (self.kind.as_str(), &self.of_type) {
            ("NON_NULL", Some(inner)) => format!("{}!", inner.sdl()),
            ("LIST", Some(inner)) => format!("[{}]", inner.sdl()),
            _ => self.name.clone().unwrap_or_else(|| "Unknown".into()),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct EnumValue {
    pub name: String,
    pub is_deprecated: bool,
    pub deprecation_reason: Option<String>,
}

/// One introspection request and how it went.
#[derive(Debug, Clone, Serialize)]
pub struct Attempt {
    pub tier: &'static str,
    pub variant: &'static str,
    pub transport: &'static str,
    pub status: u16,
    /// `schema`, `errors: <first message>`, `http <status>` or `error: <transport error>`.
    pub result: String,
}

/// The attempt that worked.
#[derive(Debug, Clone, Serialize)]
pub struct Used {
    pub tier: &'static str,
    pub variant: &'static str,
    pub transport: &'static str,
}

#[derive(Debug, Clone, Default)]
pub struct IntrospectOutcome {
    /// Parsed schema (full or compact tier).
    pub schema: Option<Schema>,
    /// The `__schema` JSON as received.
    pub raw: Option<Value>,
    pub used: Option<Used>,
    pub attempts: Vec<Attempt>,
}

fn newline_variant(q: &str) -> String {
    for pat in ["__schema {", "__schema{"] {
        if let Some(i) = q.find(pat) {
            return format!("{}__schema\n{{{}", &q[..i], &q[i + pat.len()..]);
        }
    }
    q.to_owned()
}

/// Tries the full then the compact query, each plain and with a newline after `__schema`
/// (defeats `__schema{` blocklists), over POST JSON, GET and POST form; then the probe query.
pub async fn introspect(
    t: &dyn Transport,
    url: &str,
    headers: &[(String, String)],
) -> Result<IntrospectOutcome, String> {
    let mut out = IntrospectOutcome::default();
    let mut first_error = None;
    let tiers = [("full", FULL_QUERY), ("compact", COMPACT_QUERY)];
    let transports = [
        GqlTransport::PostJson,
        GqlTransport::Get,
        GqlTransport::PostForm,
    ];
    let mut plan = Vec::new();
    for (tier, q) in tiers {
        for (variant, text) in [("plain", q.to_owned()), ("newline", newline_variant(q))] {
            for tr in transports {
                plan.push((tier, variant, tr, text.clone()));
            }
        }
    }
    plan.push((
        "probe",
        "plain",
        GqlTransport::PostJson,
        PROBE_QUERY.to_owned(),
    ));
    for (tier, variant, tr, query) in plan {
        let req = build_request(url, headers, tr, &[Operation::new(query)])?;
        let mut attempt = Attempt {
            tier,
            variant,
            transport: tr.name(),
            status: 0,
            result: String::new(),
        };
        match send(t, req).await {
            Err(e) => {
                attempt.result = format!("error: {e}");
                first_error.get_or_insert(e);
                out.attempts.push(attempt);
            }
            Ok(reply) => {
                attempt.status = reply.status;
                let schema = reply
                    .json
                    .as_ref()
                    .and_then(|j| j.get("data"))
                    .and_then(|d| d.get("__schema"));
                let ok = schema.is_some_and(|s| {
                    if tier == "probe" {
                        s.get("queryType").is_some_and(|q| !q.is_null())
                    } else {
                        s.get("types").is_some_and(Value::is_array)
                    }
                });
                let cut = if reply.truncated { " (truncated)" } else { "" };
                attempt.result = if ok {
                    "schema".into()
                } else if let Some(e) = reply.errors.first() {
                    format!("errors: {e}")
                } else {
                    format!("http {}{cut}", reply.status)
                };
                out.attempts.push(attempt);
                if ok {
                    let raw = schema.cloned();
                    if tier != "probe" {
                        out.schema = raw
                            .clone()
                            .map(serde_json::from_value)
                            .transpose()
                            .map_err(|e| format!("unexpected introspection shape: {e}"))?;
                    }
                    out.raw = raw;
                    out.used = Some(Used {
                        tier,
                        variant,
                        transport: tr.name(),
                    });
                    return Ok(out);
                }
            }
        }
    }
    if out.attempts.iter().all(|a| a.result.starts_with("error: ")) {
        return Err(first_error.unwrap_or_else(|| "no request sent".into()));
    }
    Ok(out)
}

const BUILTIN_SCALARS: [&str; 5] = ["String", "Int", "Float", "Boolean", "ID"];

fn root_name(r: Option<&NamedRef>) -> Option<&str> {
    r.map(|n| n.name.as_str()).filter(|n| !n.is_empty())
}

fn quote(s: &str) -> String {
    Value::String(s.to_owned()).to_string()
}

fn deprecated(is: bool, reason: Option<&str>) -> String {
    match (is, reason) {
        (false, _) => String::new(),
        (true, Some(r)) => format!(" @deprecated(reason: {})", quote(r)),
        (true, None) => " @deprecated".into(),
    }
}

fn input_value(v: &InputValue) -> String {
    match &v.default_value {
        Some(d) => format!("{}: {} = {d}", v.name, v.ty.sdl()),
        None => format!("{}: {}", v.name, v.ty.sdl()),
    }
}

/// Field signature `name(arg: T = d): R`.
fn field_sig(f: &Field) -> String {
    let args = f.args.as_deref().unwrap_or_default();
    if args.is_empty() {
        format!("{}: {}", f.name, f.ty.sdl())
    } else {
        let a: Vec<String> = args.iter().map(input_value).collect();
        format!("{}({}): {}", f.name, a.join(", "), f.ty.sdl())
    }
}

/// Prints `schema` as SDL, without introspection types and builtin scalars.
pub fn to_sdl(schema: &Schema) -> String {
    let mut out = String::new();
    let roots = [
        ("query", root_name(schema.query_type.as_ref()), "Query"),
        (
            "mutation",
            root_name(schema.mutation_type.as_ref()),
            "Mutation",
        ),
        (
            "subscription",
            root_name(schema.subscription_type.as_ref()),
            "Subscription",
        ),
    ];
    if roots.iter().any(|(_, n, d)| n.is_some_and(|n| n != *d)) {
        out.push_str("schema {\n");
        for (op, n, _) in roots {
            if let Some(n) = n {
                let _ = writeln!(out, "  {op}: {n}");
            }
        }
        out.push_str("}\n\n");
    }
    for t in &schema.types {
        if t.name.starts_with("__") || BUILTIN_SCALARS.contains(&t.name.as_str()) {
            continue;
        }
        if let Some(d) = t.description.as_deref().filter(|d| !d.is_empty()) {
            let _ = writeln!(out, "{}", quote(d));
        }
        match t.kind.as_str() {
            "SCALAR" => {
                let _ = writeln!(out, "scalar {}\n", t.name);
            }
            "UNION" => {
                let members: Vec<String> = t
                    .possible_types
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .map(TypeRef::sdl)
                    .collect();
                if members.is_empty() {
                    let _ = writeln!(out, "union {}\n", t.name);
                } else {
                    let _ = writeln!(out, "union {} = {}\n", t.name, members.join(" | "));
                }
            }
            "ENUM" => {
                let _ = writeln!(out, "enum {} {{", t.name);
                for v in t.enum_values.as_deref().unwrap_or_default() {
                    let _ = writeln!(
                        out,
                        "  {}{}",
                        v.name,
                        deprecated(v.is_deprecated, v.deprecation_reason.as_deref())
                    );
                }
                out.push_str("}\n\n");
            }
            "INPUT_OBJECT" => {
                let _ = writeln!(out, "input {} {{", t.name);
                for v in t.input_fields.as_deref().unwrap_or_default() {
                    let _ = writeln!(out, "  {}", input_value(v));
                }
                out.push_str("}\n\n");
            }
            kind => {
                let keyword = if kind == "INTERFACE" {
                    "interface"
                } else {
                    "type"
                };
                let ifaces: Vec<String> = t
                    .interfaces
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .map(TypeRef::sdl)
                    .collect();
                let implements = if ifaces.is_empty() {
                    String::new()
                } else {
                    format!(" implements {}", ifaces.join(" & "))
                };
                let _ = writeln!(out, "{keyword} {}{implements} {{", t.name);
                for f in t.fields.as_deref().unwrap_or_default() {
                    if let Some(d) = f.description.as_deref().filter(|d| !d.is_empty()) {
                        let _ = writeln!(out, "  {}", quote(d));
                    }
                    let _ = writeln!(
                        out,
                        "  {}{}",
                        field_sig(f),
                        deprecated(f.is_deprecated, f.deprecation_reason.as_deref())
                    );
                }
                out.push_str("}\n\n");
            }
        }
    }
    out.trim_end().to_owned() + "\n"
}

/// Counts and lists that point at attack surface.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Summary {
    pub types: usize,
    pub queries: Vec<String>,
    pub mutations: Vec<String>,
    pub subscriptions: Vec<String>,
    /// `Type.field` names that look security relevant.
    pub sensitive: Vec<String>,
    pub deprecated: Vec<String>,
}

static SENSITIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)pass|secret|token|apikey|api_key|private|admin|role|permission|internal|debug|ssn|card|otp|reset|hash")
        .expect("static regex")
});

/// Summarizes `schema`.
pub fn summarize(schema: &Schema) -> Summary {
    let mut s = Summary {
        types: schema
            .types
            .iter()
            .filter(|t| !t.name.starts_with("__"))
            .count(),
        ..Summary::default()
    };
    let fields_of = |name: Option<&str>| -> Vec<String> {
        let Some(name) = name else { return Vec::new() };
        schema
            .types
            .iter()
            .find(|t| t.name == name)
            .and_then(|t| t.fields.as_deref())
            .unwrap_or_default()
            .iter()
            .map(field_sig)
            .collect()
    };
    s.queries = fields_of(root_name(schema.query_type.as_ref()));
    s.mutations = fields_of(root_name(schema.mutation_type.as_ref()));
    s.subscriptions = fields_of(root_name(schema.subscription_type.as_ref()));
    for t in schema.types.iter().filter(|t| !t.name.starts_with("__")) {
        for f in t.fields.as_deref().unwrap_or_default() {
            if SENSITIVE.is_match(&f.name) {
                s.sensitive.push(format!("{}.{}", t.name, f.name));
            }
            if f.is_deprecated {
                s.deprecated.push(format!("{}.{}", t.name, f.name));
            }
        }
        for f in t.input_fields.as_deref().unwrap_or_default() {
            if SENSITIVE.is_match(&f.name) {
                s.sensitive.push(format!("{}.{}", t.name, f.name));
            }
        }
        for v in t.enum_values.as_deref().unwrap_or_default() {
            if v.is_deprecated {
                s.deprecated.push(format!("{}.{}", t.name, v.name));
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Schema {
        let v: Value =
            serde_json::from_str(include_str!("../../tests/fixtures/introspection.json")).unwrap();
        serde_json::from_value(v["data"]["__schema"].clone()).unwrap()
    }

    #[test]
    fn sdl_from_fixture() {
        let sdl = to_sdl(&fixture());
        assert!(!sdl.contains("schema {"), "default root names: {sdl}");
        assert!(
            sdl.contains(
                "type Query {\n  user(id: ID!): User\n  users(limit: Int = 10): [User!]!\n"
            ),
            "{sdl}"
        );
        assert!(
            sdl.contains("  role: Role @deprecated(reason: \"use roles\")"),
            "{sdl}"
        );
        assert!(sdl.contains("enum Role {\n  ADMIN\n  USER\n}"), "{sdl}");
        assert!(
            !sdl.contains("__Schema") && !sdl.contains("scalar String"),
            "{sdl}"
        );
    }

    #[test]
    fn summary_from_fixture() {
        let s = summarize(&fixture());
        assert_eq!(
            s.queries,
            ["user(id: ID!): User", "users(limit: Int = 10): [User!]!"]
        );
        assert!(s.mutations.is_empty());
        assert_eq!(s.sensitive, ["User.passwordHash", "User.role"]);
        assert_eq!(s.deprecated, ["User.role"]);
    }

    #[test]
    fn newline_bypass() {
        assert_eq!(
            newline_variant("{__schema{queryType{name}}}"),
            "{__schema\n{queryType{name}}}"
        );
        assert!(newline_variant(FULL_QUERY).contains("__schema\n{\n    queryType"));
    }

    #[test]
    fn empty_union_omits_equals() {
        let schema = Schema {
            types: vec![
                FullType {
                    kind: "UNION".into(),
                    name: "EmptyUnion".into(),
                    possible_types: None,
                    ..FullType::default()
                },
                FullType {
                    kind: "UNION".into(),
                    name: "ZeroUnion".into(),
                    possible_types: Some(Vec::new()),
                    ..FullType::default()
                },
                FullType {
                    kind: "UNION".into(),
                    name: "SearchResult".into(),
                    possible_types: Some(vec![
                        TypeRef {
                            kind: "OBJECT".into(),
                            name: Some("User".into()),
                            of_type: None,
                        },
                        TypeRef {
                            kind: "OBJECT".into(),
                            name: Some("Post".into()),
                            of_type: None,
                        },
                    ]),
                    ..FullType::default()
                },
            ],
            ..Schema::default()
        };
        let sdl = to_sdl(&schema);
        assert_eq!(
            sdl,
            "union EmptyUnion\n\nunion ZeroUnion\n\nunion SearchResult = User | Post\n"
        );
    }
}

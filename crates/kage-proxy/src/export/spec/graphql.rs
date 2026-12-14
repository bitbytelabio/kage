//! GraphQL schema import: an introspection result (JSON) or SDL text becomes one POST per
//! query and mutation field, with variables for every argument (sample values by type) and a
//! selection of the returned type's scalar fields. Requests go to `base_url` (the endpoint).

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use super::{Op, OpResult, SpecImportOptions, is_absolute_http, op_budget, op_error};
use crate::error::SpecError;

/// Fields selected per object level (a hostile schema must not blow up every operation).
const MAX_SELECTED: usize = 50;
/// Nesting of generated input objects and selections.
const MAX_DEPTH: usize = 3;
/// List nesting accepted in an SDL type (`[[Int]]` is 2).
const MAX_LIST_NESTING: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
enum TRef {
    Named(String),
    List(Box<TRef>),
    NonNull(Box<TRef>),
}

impl TRef {
    fn named(&self) -> &str {
        match self {
            TRef::Named(n) => n,
            TRef::List(t) | TRef::NonNull(t) => t.named(),
        }
    }

    fn render(&self) -> String {
        match self {
            TRef::Named(n) => n.clone(),
            TRef::List(t) => format!("[{}]", t.render()),
            TRef::NonNull(t) => format!("{}!", t.render()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Object,
    Input,
    Enum,
    Scalar,
    Union,
}

#[derive(Debug, Clone)]
struct Field {
    name: String,
    args: Vec<(String, TRef)>,
    ty: TRef,
}

#[derive(Debug, Clone)]
struct Ty {
    kind: Kind,
    fields: Vec<Field>,
    values: Vec<String>,
}

#[derive(Debug, Default)]
struct Schema {
    types: BTreeMap<String, Ty>,
    query: String,
    mutation: String,
}

/// Whether `text` looks like GraphQL SDL (and not OpenAPI/Swagger YAML).
pub(super) fn looks_like_sdl(text: &str) -> bool {
    let is_yaml_spec_key = |s: &str| {
        s.starts_with("openapi:")
            || s.starts_with("swagger:")
            || s.starts_with("\"openapi\":")
            || s.starts_with("\"swagger\":")
            || s.starts_with("'openapi':")
            || s.starts_with("'swagger':")
    };
    if text.lines().any(|line| {
        let raw = line.trim_start_matches('\u{feff}');
        let trimmed = raw.trim_start();
        is_yaml_spec_key(raw)
            || (is_yaml_spec_key(trimmed)
                && trimmed
                    .split_once(':')
                    .map(|(_, v)| v.trim().trim_matches(['"', '\'']))
                    .is_some_and(|v| v.starts_with("3.") || v.starts_with("2.")))
    }) {
        return false;
    }
    text.lines().any(|line| {
        let l = line.trim_start_matches('\u{feff}').trim_start();
        is_sdl_decl(l)
    })
}

fn is_sdl_decl(l: &str) -> bool {
    let l = l
        .strip_prefix("extend")
        .filter(|r| r.starts_with(char::is_whitespace))
        .map_or(l, str::trim_start);
    if let Some(rest) = l.strip_prefix("schema") {
        return rest.is_empty()
            || rest.starts_with(|c: char| c.is_whitespace() || c == '{' || c == '@');
    }
    ["type", "interface", "input", "enum", "union"]
        .iter()
        .any(|kw| {
            l.strip_prefix(kw)
                .filter(|r| r.starts_with(char::is_whitespace))
                .map(str::trim_start)
                .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_'))
        })
}

/// Whether `doc` is an introspection result.
pub(super) fn is_introspection(doc: &Value) -> bool {
    doc.pointer("/data/__schema").is_some() || doc.get("__schema").is_some()
}

pub(super) fn operations_from_introspection(
    doc: &Value,
    opts: &SpecImportOptions,
) -> Result<Vec<OpResult>, SpecError> {
    let s = doc
        .pointer("/data/__schema")
        .or_else(|| doc.get("__schema"))
        .unwrap_or(&Value::Null);
    let mut schema = Schema {
        query: s
            .pointer("/queryType/name")
            .and_then(Value::as_str)
            .unwrap_or("Query")
            .to_owned(),
        mutation: s
            .pointer("/mutationType/name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        ..Schema::default()
    };
    fn tref(v: &Value) -> TRef {
        match v["kind"].as_str() {
            Some("NON_NULL") => TRef::NonNull(Box::new(tref(&v["ofType"]))),
            Some("LIST") => TRef::List(Box::new(tref(&v["ofType"]))),
            _ => TRef::Named(v["name"].as_str().unwrap_or("String").to_owned()),
        }
    }
    for t in s["types"].as_array().into_iter().flatten() {
        let Some(name) = t["name"].as_str() else {
            continue;
        };
        let kind = match t["kind"].as_str() {
            Some("OBJECT" | "INTERFACE") => Kind::Object,
            Some("INPUT_OBJECT") => Kind::Input,
            Some("ENUM") => Kind::Enum,
            Some("UNION") => Kind::Union,
            _ => Kind::Scalar,
        };
        let fields_of = |key: &str| -> Vec<Field> {
            t[key]
                .as_array()
                .into_iter()
                .flatten()
                .map(|f| Field {
                    name: f["name"].as_str().unwrap_or_default().to_owned(),
                    args: f["args"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|a| {
                            (
                                a["name"].as_str().unwrap_or_default().to_owned(),
                                tref(&a["type"]),
                            )
                        })
                        .collect(),
                    ty: tref(&f["type"]),
                })
                .collect()
        };
        let fields = if kind == Kind::Input {
            fields_of("inputFields")
        } else {
            fields_of("fields")
        };
        let values = t["enumValues"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v["name"].as_str().map(str::to_owned))
            .collect();
        schema.types.insert(
            name.to_owned(),
            Ty {
                kind,
                fields,
                values,
            },
        );
    }
    operations(&schema, opts)
}

pub(super) fn operations_from_sdl(
    text: &str,
    opts: &SpecImportOptions,
) -> Result<Vec<OpResult>, SpecError> {
    let schema = parse_sdl(text).map_err(|e| SpecError::Malformed(format!("GraphQL SDL: {e}")))?;
    operations(&schema, opts)
}

fn operations(schema: &Schema, opts: &SpecImportOptions) -> Result<Vec<OpResult>, SpecError> {
    let endpoint = opts.base_url.trim();
    if !is_absolute_http(endpoint) {
        return Err(SpecError::NoBaseUrl);
    }
    let budget = op_budget(opts);
    let mut out = Vec::new();
    for (root, keyword) in [(&schema.query, "query"), (&schema.mutation, "mutation")] {
        let Some(t) = schema.types.get(root.as_str()) else {
            continue;
        };
        for f in t.fields.iter().take(budget.saturating_sub(out.len())) {
            out.push(operation(schema, endpoint, keyword, f));
        }
    }
    Ok(out)
}

fn operation(schema: &Schema, endpoint: &str, keyword: &str, f: &Field) -> OpResult {
    let label = format!("{keyword} {}", f.name);
    if f.name.is_empty() {
        return Err(op_error(label, "field without a name"));
    }
    let mut decl = Vec::new();
    let mut pass = Vec::new();
    let mut vars = Map::new();
    for (name, ty) in &f.args {
        decl.push(format!("${name}: {}", ty.render()));
        pass.push(format!("{name}: ${name}"));
        vars.insert(name.clone(), sample(schema, ty, 0));
    }
    let op_name: String = {
        let mut c = f.name.chars();
        let first: String = c
            .next()
            .map(|c| c.to_uppercase().collect())
            .unwrap_or_default();
        format!("{first}{}", c.as_str())
    };
    let mut q = format!("{keyword} {op_name}");
    if !decl.is_empty() {
        q.push_str(&format!("({})", decl.join(", ")));
    }
    q.push_str(&format!(" {{ {}", f.name));
    if !pass.is_empty() {
        q.push_str(&format!("({})", pass.join(", ")));
    }
    let sel = selection(schema, f.ty.named(), 1);
    if !sel.is_empty() {
        q.push(' ');
        q.push_str(&sel);
    }
    q.push_str(" }");
    let body = json!({"query": q, "variables": vars, "operationName": op_name})
        .to_string()
        .into_bytes();
    Ok(Op {
        label,
        method: "POST".to_owned(),
        url: endpoint.to_owned(),
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        body,
    })
}

/// `{ a b c { d } }` for object types; empty for scalars and enums.
fn selection(schema: &Schema, ty: &str, depth: usize) -> String {
    let Some(t) = schema.types.get(ty) else {
        return String::new();
    };
    match t.kind {
        Kind::Union => "{ __typename }".to_owned(),
        Kind::Object => {
            let mut parts = Vec::new();
            for f in &t.fields {
                if parts.len() >= MAX_SELECTED {
                    break;
                }
                // Fields with required arguments cannot be selected without values.
                if f.args.iter().any(|(_, a)| matches!(a, TRef::NonNull(_))) {
                    continue;
                }
                match schema.types.get(f.ty.named()).map(|t| t.kind) {
                    None | Some(Kind::Scalar | Kind::Enum) => parts.push(f.name.clone()),
                    Some(Kind::Object | Kind::Union) if depth < MAX_DEPTH - 1 => {
                        let sub = selection(schema, f.ty.named(), depth + 1);
                        if !sub.is_empty() {
                            parts.push(format!("{} {sub}", f.name));
                        }
                    }
                    _ => {}
                }
            }
            if parts.is_empty() {
                parts.push("__typename".to_owned());
            }
            format!("{{ {} }}", parts.join(" "))
        }
        _ => String::new(),
    }
}

/// A sample value of `ty`.
fn sample(schema: &Schema, ty: &TRef, depth: usize) -> Value {
    match ty {
        TRef::NonNull(t) => sample(schema, t, depth),
        TRef::List(t) => json!([sample(schema, t, depth)]),
        TRef::Named(n) => match n.as_str() {
            "Int" => json!(1),
            "Float" => json!(1.5),
            "Boolean" => json!(true),
            "ID" => json!("1"),
            "String" => json!("test"),
            _ => match schema.types.get(n) {
                Some(t) if t.kind == Kind::Enum => {
                    t.values.first().map_or(Value::Null, |v| json!(v))
                }
                Some(t) if t.kind == Kind::Input && depth < MAX_DEPTH => {
                    let m: Map<String, Value> = t
                        .fields
                        .iter()
                        .take(MAX_SELECTED)
                        .map(|f| (f.name.clone(), sample(schema, &f.ty, depth + 1)))
                        .collect();
                    Value::Object(m)
                }
                Some(t) if t.kind == Kind::Input => json!({}),
                _ => json!("test"),
            },
        },
    }
}

// ---- SDL ----

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Name(String),
    Punct(char),
    /// A string literal used as a value (a default after `=`); descriptions are skipped.
    Str,
}

fn lex(text: &str) -> Result<Vec<Tok>, String> {
    let b: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_whitespace() || c == ',' || c == '\u{feff}' {
            i += 1;
        } else if c == '#' {
            while i < b.len() && b[i] != '\n' {
                i += 1;
            }
        } else if c == '"' {
            // Descriptions are skipped; a string after `=` is a default value, kept as one
            // token so the parser consumes it as the value.
            let value = out.last() == Some(&Tok::Punct('='));
            if b[i..].starts_with(&['"', '"', '"']) {
                // GraphQL §2.9.4: only `\"""` is an escape sequence inside block strings.
                i += 3;
                let mut closed = false;
                while i < b.len() {
                    if b[i..].starts_with(&['\\', '"', '"', '"']) {
                        i += 4;
                    } else if b[i..].starts_with(&['"', '"', '"']) {
                        i += 3;
                        closed = true;
                        break;
                    } else {
                        i += 1;
                    }
                }
                if !closed {
                    return Err("unterminated block string".to_owned());
                }
            } else {
                i += 1;
                let mut closed = false;
                while i < b.len() {
                    if b[i] == '"' {
                        i += 1;
                        closed = true;
                        break;
                    }
                    i += if b[i] == '\\' { 2 } else { 1 };
                }
                if !closed {
                    return Err("unterminated string".to_owned());
                }
            }
            if value {
                out.push(Tok::Str);
            }
        } else if c.is_alphanumeric() || c == '_' || c == '-' || c == '.' {
            let start = i;
            let is_num = c.is_ascii_digit() || c == '-';
            while i < b.len()
                && (b[i].is_alphanumeric()
                    || b[i] == '_'
                    || b[i] == '-'
                    || b[i] == '.'
                    || (is_num && b[i] == '+' && i > start && matches!(b[i - 1], 'e' | 'E')))
            {
                i += 1;
            }
            out.push(Tok::Name(b[start..i].iter().collect()));
        } else if "{}()[]:!=@|&$".contains(c) {
            out.push(Tok::Punct(c));
            i += 1;
        } else {
            return Err(format!("unexpected character {c:?}"));
        }
    }
    Ok(out)
}

struct P {
    t: Vec<Tok>,
    i: usize,
}

impl P {
    fn peek(&self) -> Option<&Tok> {
        self.t.get(self.i)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.t.get(self.i).cloned();
        self.i += 1;
        t
    }

    fn is(&self, c: char) -> bool {
        self.peek() == Some(&Tok::Punct(c))
    }

    fn eat(&mut self, c: char) -> bool {
        let yes = self.is(c);
        if yes {
            self.i += 1;
        }
        yes
    }

    fn expect(&mut self, c: char) -> Result<(), String> {
        if self.eat(c) {
            Ok(())
        } else {
            Err(format!("expected {c:?} at token {}", self.i))
        }
    }

    fn name(&mut self) -> Result<String, String> {
        match self.next() {
            Some(Tok::Name(n)) => Ok(n),
            t => Err(format!("expected a name, got {t:?}")),
        }
    }

    /// Skips a balanced `(…)`, `[…]` or `{…}` group starting at the current token.
    fn skip_group(&mut self) {
        let mut depth = 0i32;
        while let Some(t) = self.next() {
            match t {
                Tok::Punct('(' | '[' | '{') => depth += 1,
                Tok::Punct(')' | ']' | '}') => {
                    depth -= 1;
                    if depth <= 0 {
                        return;
                    }
                }
                _ if depth == 0 => return,
                _ => {}
            }
        }
    }

    /// Skips `@name(args)` directives.
    fn skip_directives(&mut self) -> Result<(), String> {
        while self.eat('@') {
            self.name()?;
            if self.is('(') {
                self.skip_group();
            }
        }
        Ok(())
    }

    fn tref(&mut self) -> Result<TRef, String> {
        // List nesting is counted first: deep `[[[…` input must not recurse.
        let mut lists = 0;
        while self.eat('[') {
            lists += 1;
            if lists > MAX_LIST_NESTING {
                return Err(format!("list types nested deeper than {MAX_LIST_NESTING}"));
            }
        }
        let mut t = TRef::Named(self.name()?);
        if self.eat('!') {
            t = TRef::NonNull(Box::new(t));
        }
        for _ in 0..lists {
            self.expect(']')?;
            t = TRef::List(Box::new(t));
            if self.eat('!') {
                t = TRef::NonNull(Box::new(t));
            }
        }
        Ok(t)
    }

    /// `name: Type (= default)? @dirs` items up to `close`.
    fn values(&mut self, close: char) -> Result<Vec<(String, TRef)>, String> {
        let mut out = Vec::new();
        while !self.eat(close) {
            let n = self.name()?;
            self.expect(':')?;
            let t = self.tref()?;
            if self.eat('=') {
                match self.peek() {
                    Some(Tok::Punct('[' | '{')) => self.skip_group(),
                    _ => {
                        self.next();
                    }
                }
            }
            self.skip_directives()?;
            out.push((n, t));
        }
        Ok(out)
    }

    fn fields(&mut self) -> Result<Vec<Field>, String> {
        self.expect('{')?;
        let mut out = Vec::new();
        while !self.eat('}') {
            let name = self.name()?;
            let args = if self.eat('(') {
                self.values(')')?
            } else {
                Vec::new()
            };
            self.expect(':')?;
            let ty = self.tref()?;
            self.skip_directives()?;
            out.push(Field { name, args, ty });
        }
        Ok(out)
    }
}

fn parse_sdl(text: &str) -> Result<Schema, String> {
    let mut p = P {
        t: lex(text)?,
        i: 0,
    };
    let mut s = Schema {
        query: "Query".to_owned(),
        mutation: "Mutation".to_owned(),
        ..Schema::default()
    };
    let add = |s: &mut Schema, name: String, ty: Ty| {
        let e = s.types.entry(name).or_insert(Ty {
            kind: ty.kind,
            fields: Vec::new(),
            values: Vec::new(),
        });
        e.fields.extend(ty.fields);
        e.values.extend(ty.values);
    };
    while let Some(t) = p.next() {
        let Tok::Name(kw) = t else {
            return Err(format!("unexpected {t:?} at token {}", p.i - 1));
        };
        let is_extend = kw == "extend";
        let kw = if is_extend { p.name()? } else { kw };
        match kw.as_str() {
            "schema" => {
                p.skip_directives()?;
                if is_extend && !p.is('{') {
                    continue;
                }
                p.expect('{')?;
                while !p.eat('}') {
                    let op = p.name()?;
                    p.expect(':')?;
                    let ty = p.name()?;
                    match op.as_str() {
                        "query" => s.query = ty,
                        "mutation" => s.mutation = ty,
                        _ => {}
                    }
                }
            }
            "type" | "interface" | "input" => {
                let name = p.name()?;
                if p.peek() == Some(&Tok::Name("implements".to_owned())) {
                    p.next();
                    p.eat('&');
                    while matches!(p.peek(), Some(Tok::Name(_))) {
                        p.next();
                        if !p.eat('&') {
                            break;
                        }
                    }
                }
                p.skip_directives()?;
                let kind = if kw == "input" {
                    Kind::Input
                } else {
                    Kind::Object
                };
                let fields = if !p.is('{') {
                    Vec::new()
                } else if kind == Kind::Input {
                    p.expect('{')?;
                    p.values('}')?
                        .into_iter()
                        .map(|(name, ty)| Field {
                            name,
                            args: Vec::new(),
                            ty,
                        })
                        .collect()
                } else {
                    p.fields()?
                };
                add(
                    &mut s,
                    name,
                    Ty {
                        kind,
                        fields,
                        values: Vec::new(),
                    },
                );
            }
            "enum" => {
                let name = p.name()?;
                p.skip_directives()?;
                let mut values = Vec::new();
                if p.eat('{') {
                    while !p.eat('}') {
                        values.push(p.name()?);
                        p.skip_directives()?;
                    }
                }
                add(
                    &mut s,
                    name,
                    Ty {
                        kind: Kind::Enum,
                        fields: Vec::new(),
                        values,
                    },
                );
            }
            "scalar" => {
                let name = p.name()?;
                p.skip_directives()?;
                add(
                    &mut s,
                    name,
                    Ty {
                        kind: Kind::Scalar,
                        fields: Vec::new(),
                        values: Vec::new(),
                    },
                );
            }
            "union" => {
                let name = p.name()?;
                p.skip_directives()?;
                if p.eat('=') {
                    p.eat('|');
                    while matches!(p.peek(), Some(Tok::Name(_))) {
                        p.next();
                        if !p.eat('|') {
                            break;
                        }
                    }
                }
                add(
                    &mut s,
                    name,
                    Ty {
                        kind: Kind::Union,
                        fields: Vec::new(),
                        values: Vec::new(),
                    },
                );
            }
            "directive" => {
                p.expect('@')?;
                p.name()?;
                if p.is('(') {
                    p.skip_group();
                }
                if p.peek() == Some(&Tok::Name("repeatable".to_owned())) {
                    p.next();
                }
                if p.name()? != "on" {
                    return Err("expected `on` in a directive definition".to_owned());
                }
                p.eat('|');
                while matches!(p.peek(), Some(Tok::Name(_))) {
                    p.next();
                    if !p.eat('|') {
                        break;
                    }
                }
            }
            other => return Err(format!("unexpected {other:?}")),
        }
    }
    if !s.types.contains_key(&s.mutation) {
        s.mutation.clear();
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    fn opts() -> SpecImportOptions {
        SpecImportOptions {
            base_url: "https://api.test/graphql".to_owned(),
            ..SpecImportOptions::default()
        }
    }

    fn bodies(ops: Vec<OpResult>) -> Vec<Value> {
        ops.into_iter()
            .map(|o| serde_json::from_slice(&o.unwrap().body).unwrap())
            .collect()
    }

    const SDL: &str = r#"
        """The root"""
        schema { query: Root mutation: Mut }
        scalar DateTime @specifiedBy(url: "x")
        directive @auth(role: String = "admin") repeatable on FIELD_DEFINITION | OBJECT
        enum Role { ADMIN USER }
        input NewUser { name: String!, role: Role = USER, tags: [String!] = ["a"] }
        interface Node { id: ID! }
        type User implements Node & Entity @key(fields: "id") {
          id: ID!
          "the name" name: String @auth
          role: Role
          friends(first: Int = 10): [User!]!
          posts(after: String!): [Post]
          created: DateTime
        }
        type Post { title: String }
        union Result = User | Post
        type Root { user(id: ID!): User  search(q: String, limit: Int): [Result] }
        type Mut { addUser(input: NewUser!): User }
        extend type Root { me: User }
    "#;

    #[test]
    fn sdl_becomes_operations_with_variables_and_selections() {
        assert!(looks_like_sdl(SDL));
        let b = bodies(operations_from_sdl(SDL, &opts()).unwrap());
        assert_eq!(b.len(), 4, "{b:?}");
        assert_eq!(
            b[0]["query"],
            "query User($id: ID!) { user(id: $id) { id name role friends { id name role created } created } }"
        );
        assert_eq!(b[0]["variables"], json!({"id": "1"}));
        assert_eq!(
            b[1]["query"],
            "query Search($q: String, $limit: Int) { search(q: $q, limit: $limit) { __typename } }"
        );
        assert_eq!(b[2]["operationName"], "Me");
        assert_eq!(
            b[3]["query"],
            "mutation AddUser($input: NewUser!) { addUser(input: $input) { id name role friends { id name role created } created } }"
        );
        assert_eq!(
            b[3]["variables"],
            json!({"input": {"name": "test", "role": "ADMIN", "tags": ["test"]}})
        );
    }

    #[test]
    fn string_defaults_do_not_eat_the_next_argument() {
        let sdl = r#"type Query { f(a: String = "x", b: Int): String }"#;
        let b = bodies(operations_from_sdl(sdl, &opts()).unwrap());
        assert_eq!(
            b[0]["query"],
            "query F($a: String, $b: Int) { f(a: $a, b: $b) }"
        );
    }

    #[test]
    fn introspection_json_imports_too() {
        let doc = json!({"data": {"__schema": {
        "queryType": {"name": "Query"}, "mutationType": null,
        "types": [
            {"kind": "OBJECT", "name": "Query", "fields": [
                {"name": "item", "args": [{"name": "n", "type": {"kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "Int"}}}],
                 "type": {"kind": "OBJECT", "name": "Item"}}]},
            {"kind": "OBJECT", "name": "Item", "fields": [{"name": "sku", "args": [], "type": {"kind": "SCALAR", "name": "String"}}]},
            {"kind": "SCALAR", "name": "Int"}, {"kind": "SCALAR", "name": "String"}
        ]}}});
        assert!(is_introspection(&doc));
        let b = bodies(operations_from_introspection(&doc, &opts()).unwrap());
        assert_eq!(
            b,
            [
                json!({"query": "query Item($n: Int!) { item(n: $n) { sku } }", "variables": {"n": 1}, "operationName": "Item"})
            ]
        );
    }

    #[test]
    fn needs_an_endpoint_and_valid_sdl() {
        let deep = format!(
            "type Query {{ a: {}Int{} }}",
            "[".repeat(100_000),
            "]".repeat(100_000)
        );
        assert!(
            operations_from_sdl(&deep, &opts()).is_err(),
            "deep list nesting is refused, not recursed"
        );
        let ok =
            bodies(operations_from_sdl("type Query { m(x: [[Int!]!]!): Int }", &opts()).unwrap());
        assert_eq!(ok[0]["query"], "query M($x: [[Int!]!]!) { m(x: $x) }");
        assert_eq!(ok[0]["variables"], json!({"x": [[1]]}));
        assert_matches!(
            operations_from_sdl("type Query { a: Int }", &SpecImportOptions::default()),
            Err(SpecError::NoBaseUrl)
        );
        assert!(operations_from_sdl("type Query { a( }", &opts()).is_err());
    }

    #[test]
    fn handles_federation_extend_schema_block_strings_plus_exp_and_multiline_headers() {
        let sdl = r#"
            extend schema @link(url: "https://specs.apollo.dev/federation/v2.0", import: ["@key"])

            """Escaped triple quote \""" and literal backslash \ and double \\""" still inside"""
            type Query
            {
              calc(x: Float = 1e+5, y: Float = -2.5E+10): String
              openapi: String
            }
        "#;
        assert!(looks_like_sdl(sdl));
        let b = bodies(operations_from_sdl(sdl, &opts()).expect("parses"));
        assert_eq!(b.len(), 2, "{b:?}");
        assert_eq!(
            b[0]["query"],
            "query Calc($x: Float, $y: Float) { calc(x: $x, y: $y) }"
        );

        // Unterminated block string (including trailing `\"""` which is an escape per §2.9.4).
        let err = lex(r#""""C:\""" type Query { a: Int }"#).expect_err("unterminated");
        assert_eq!(err, "unterminated block string");

        // OpenAPI/Swagger YAML must not be mistaken for SDL even if descriptions mention `type X`.
        let openapi_yaml = "openapi: 3.0.3\ninfo:\n  description: |\n    type User\npaths: {}\n";
        assert!(!looks_like_sdl(openapi_yaml));
        let swagger_yaml = "swagger: \"2.0\"\ninfo:\n  description: |\n    enum Role\n";
        assert!(!looks_like_sdl(swagger_yaml));

        // Multi-line SDL headers without `{` on the same line are detected.
        for header in [
            "interface Node\n{\n  id: ID!\n}",
            "input Filter\n{\n  q: String\n}",
            "enum Role\n{\n  ADMIN\n}",
            "union Res =\n  A | B",
            "schema\n{\n  query: Root\n}",
            "extend schema @link(url: \"https://example.test\")",
        ] {
            assert!(looks_like_sdl(header), "should detect SDL: {header}");
        }
    }
}

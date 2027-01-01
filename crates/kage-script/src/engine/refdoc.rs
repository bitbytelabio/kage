//! `kage ref`: BM25 over the function registry, the Rhai types, the stdlib signatures and the
//! bundled examples. Scored `2·BM25(name) + BM25(doc)`, like ida-nexus's `reference`.

use std::collections::HashMap;
use std::fmt::Write as _;

use crate::registry::FnDesc;

include!(concat!(env!("OUT_DIR"), "/examples.rs"));

/// One documented item.
#[derive(Debug, Clone)]
pub struct RefEntry {
    pub name: String,
    pub signature: String,
    pub doc: String,
    pub example: String,
    /// `fn` (registry), `method` (a type's method), `stdlib`.
    pub kind: &'static str,
    pub effect: &'static str,
}

/// Docs of the custom types' members (not in the registry).
const TYPE_DOCS: &[(&str, &str, &str)] = &[
    (
        "Profile.start / stop / open / js / cookies / set_cookies / storage / screenshot / cdp",
        "Profile.open(url) -> map; .js(code) -> any; .cookies() -> array; .set_cookies(array); .storage(origin) -> map; .screenshot() -> map; .cdp(method, params) -> any",
        "A browser profile from browser.profile(name): drive it through the capture proxy (tag profile-<name>). open waits for load; cdp runs on the driven page.",
    ),
    (
        "Exchange.id / url / method / status / len / tag / parent / host / ts / ct / origin / handle",
        "Exchange.<field>",
        "Metadata fields of a recorded exchange. `ex[\"key\"]` reads any field of the underlying row.",
    ),
    (
        "Exchange.req / Exchange.resp",
        "Exchange.req -> Message",
        "The request or response side: head, headers, decoded body (≤1 MiB), status.",
    ),
    (
        "Exchange.to_req",
        "Exchange.to_req() -> Request",
        "An editable copy of the exchange's request, to send with http.send. Records the exchange as the replay's parent.",
    ),
    (
        "Exchange.to_map",
        "Exchange.to_map() -> map",
        "The exchange row as a map.",
    ),
    (
        "Message.header",
        "Message.header(name: string) -> string",
        "First value of a header (case-insensitive); empty when absent.",
    ),
    (
        "Message.body_text",
        "Message.body_text(range?: string) -> string",
        "The body; with \"A:B\" reads that byte range of the full body from the store.",
    ),
    (
        "Message.grep",
        "Message.grep(re: string, ctx?: int) -> string",
        "Lines of head+body matching a regex, numbered, with context lines.",
    ),
    (
        "Message.json",
        "Message.json(path?: string) -> any",
        "The body parsed as JSON; a dotted path (`data.items.0.id`) selects a member.",
    ),
    (
        "Request.set_header / add_header / del_header",
        "Request.set_header(name, value) -> Request",
        "Header edits; chainable. Values may be Secrets (sent in plaintext, never printed).",
    ),
    (
        "Request.path",
        "Request.path(p: string) -> Request",
        "Replaces the URL path (and query when `p` has `?`).",
    ),
    (
        "Request.query_set / query_del",
        "Request.query_set(k, v) -> Request",
        "Sets or removes one query parameter.",
    ),
    (
        "Request.form_set",
        "Request.form_set(k, v) -> Request",
        "Sets one x-www-form-urlencoded body field.",
    ),
    (
        "Request.json_set",
        "Request.json_set(path, v) -> Request",
        "Sets a dotted path in the JSON body (creates objects).",
    ),
    (
        "Request.body / method / url",
        "Request.body(b) -> Request",
        "Replaces the body, method or URL.",
    ),
    (
        "Request.raw",
        "Request.raw() -> string",
        "The request as HTTP/1.1 text.",
    ),
    (
        "request",
        "request(method: string, url: string) -> Request",
        "A new request from scratch; `request(#{method, url, headers, body})` also works.",
    ),
    (
        "Secret",
        "Secret",
        "A vault value. Printing shows `‹kind len=N sha256:xxxxxx›`. A request header/body or a function that sends or vaults it (http.send, ws.send, scan.probe, persona.*, grpc/graphql calls, account/secret setters) gets the plaintext; a function that reads returns one derived Secret (`‹derived›`: no length; read a field with `s[\"data\"]`; a failure comes back as a derived Secret too, never thrown); vault setters keep vault values only, not values derived from them; a secret is never compressed; any other function refuses it (it would store or run it readable). `\"Bearer \" + s` stays a Secret. In a recorded request, vault placeholders are filled in only when the caller wrote them outside scripts: pass Secrets instead. `.reveal()` returns the plaintext and is audited.",
    ),
];

fn tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in s.chars() {
        if c.is_alphanumeric() {
            cur.extend(c.to_lowercase());
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

struct Field {
    docs: Vec<HashMap<String, f64>>,
    lens: Vec<f64>,
    df: HashMap<String, f64>,
    avg: f64,
}

impl Field {
    fn new(texts: impl Iterator<Item = String>) -> Self {
        let mut docs = Vec::new();
        let mut lens = Vec::new();
        let mut df: HashMap<String, f64> = HashMap::new();
        for t in texts {
            let toks = tokens(&t);
            lens.push(toks.len() as f64);
            let mut tf: HashMap<String, f64> = HashMap::new();
            for tok in toks {
                *tf.entry(tok).or_default() += 1.0;
            }
            for k in tf.keys() {
                *df.entry(k.clone()).or_default() += 1.0;
            }
            docs.push(tf);
        }
        let avg = if lens.is_empty() {
            1.0
        } else {
            (lens.iter().sum::<f64>() / lens.len() as f64).max(1.0)
        };
        Self {
            docs,
            lens,
            df,
            avg,
        }
    }

    fn score(&self, i: usize, q: &[String]) -> f64 {
        const K1: f64 = 1.2;
        const B: f64 = 0.75;
        let n = self.docs.len() as f64;
        let mut s = 0.0;
        for t in q {
            let Some(tf) = self.docs[i].get(t) else {
                continue;
            };
            let df = self.df.get(t).copied().unwrap_or(0.0);
            let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
            s += idf * tf * (K1 + 1.0) / (tf + K1 * (1.0 - B + B * self.lens[i] / self.avg));
        }
        s
    }
}

/// The searchable reference.
pub struct RefIndex {
    entries: Vec<RefEntry>,
    names: Field,
    docs: Field,
    ex_names: Field,
    ex_docs: Field,
}

impl RefIndex {
    /// Builds the index from registry descriptors plus stdlib signatures `(name, signature)`.
    pub fn build<'a>(
        descs: impl Iterator<Item = &'a FnDesc>,
        stdlib: Vec<(String, String)>,
    ) -> Self {
        let mut entries: Vec<RefEntry> = descs
            .map(|d| {
                let mut doc = d.doc.to_owned();
                for p in d.params.iter().filter(|p| !p.flatten) {
                    let _ = write!(doc, "\n  {}: {} — {}", p.name, p.ty, p.doc);
                }
                if !d.options.is_empty() {
                    doc.push_str("\n  options:");
                    for (k, ty, od) in &d.options {
                        let _ = write!(doc, "\n    {k}: {ty} — {od}");
                    }
                }
                RefEntry {
                    name: d.name.clone(),
                    signature: format!("fn {}", d.signature()),
                    doc,
                    example: d.example.to_owned(),
                    kind: "fn",
                    effect: d.effect.as_str(),
                }
            })
            .collect();
        entries.extend(TYPE_DOCS.iter().map(|(name, sig, doc)| RefEntry {
            name: (*name).to_owned(),
            signature: (*sig).to_owned(),
            doc: (*doc).to_owned(),
            example: String::new(),
            kind: "method",
            effect: "",
        }));
        entries.extend(stdlib.into_iter().map(|(name, sig)| RefEntry {
            name,
            doc: String::new(),
            signature: format!("fn {sig}"),
            example: String::new(),
            kind: "stdlib",
            effect: "",
        }));
        let names = Field::new(entries.iter().map(|e| e.name.replace(['.', '_'], " ")));
        let docs = Field::new(entries.iter().map(|e| format!("{} {}", e.doc, e.example)));
        let ex_names = Field::new(
            EXAMPLES
                .iter()
                .map(|(n, _)| n.replace(['/', '-', '_', '.'], " ")),
        );
        let ex_docs = Field::new(EXAMPLES.iter().map(|(_, t)| (*t).to_owned()));
        Self {
            entries,
            names,
            docs,
            ex_names,
            ex_docs,
        }
    }

    /// Entries ranked for `query`, best first.
    pub fn rank(&self, query: &str, limit: usize) -> Vec<&RefEntry> {
        let q = tokens(query);
        let mut scored: Vec<(f64, usize)> = (0..self.entries.len())
            .map(|i| {
                // Registry functions outrank stdlib helpers on ties.
                let bias = if self.entries[i].kind == "fn" {
                    1e-6
                } else {
                    0.0
                };
                (
                    2.0 * self.names.score(i, &q) + self.docs.score(i, &q) + bias,
                    i,
                )
            })
            .filter(|(s, _)| *s > 1e-5)
            .collect();
        scored.sort_by(|a, b| b.0.total_cmp(&a.0));
        scored
            .into_iter()
            .take(limit)
            .map(|(_, i)| &self.entries[i])
            .collect()
    }

    /// The bundled example best matching `query`.
    pub fn best_example(&self, query: &str) -> Option<(&'static str, &'static str)> {
        let q = tokens(query);
        (0..EXAMPLES.len())
            .map(|i| {
                (
                    2.0 * self.ex_names.score(i, &q) + self.ex_docs.score(i, &q),
                    i,
                )
            })
            .filter(|(s, _)| *s > 0.0)
            .max_by(|a, b| a.0.total_cmp(&b.0))
            .map(|(_, i)| EXAMPLES[i])
    }

    /// `kage ref <query>`: an exact entry name prints that entry only (every overload of it);
    /// otherwise, and for a name that is a namespace, a type or a method too, the top hit in
    /// full, the rest as signature plus first sentence, then the best example.
    pub fn search(&self, query: &str, limit: usize) -> String {
        let q = query.trim();
        let exact: Vec<&RefEntry> = self
            .entries
            .iter()
            .filter(|e| e.name.eq_ignore_ascii_case(q))
            .collect();
        // `secret` is a namespace besides the type `Secret`; `bake` is `codec.bake` besides the
        // helper `bake`.
        let only_these = exact.iter().any(|e| e.kind == "fn")
            || !self.entries.iter().any(|e| {
                e.name.split_once('.').is_some_and(|(ns, method)| {
                    ns.eq_ignore_ascii_case(q) || method.eq_ignore_ascii_case(q)
                })
            });
        if !exact.is_empty() && only_these {
            let mut out = String::new();
            for e in exact {
                write_full(&mut out, e);
            }
            return out;
        }
        let hits = self.rank(query, limit.max(1));
        let mut out = String::new();
        if let Some((first, rest)) = hits.split_first() {
            write_full(&mut out, first);
            if !rest.is_empty() {
                out.push_str("---\n");
                for e in rest {
                    out.push_str(&e.signature);
                    if !e.effect.is_empty() {
                        let _ = write!(out, "  [{}]", e.effect);
                    }
                    let summary = first_sentence(&e.doc);
                    if !summary.is_empty() {
                        let _ = write!(out, " — {summary}");
                    }
                    out.push('\n');
                }
            }
            out.push_str("---\n");
        } else {
            let _ = writeln!(out, "no matches for {query:?}; try `kage ref --dump`");
        }
        if let Some((name, text)) = self.best_example(query) {
            let clipped: String = text.chars().take(1200).collect();
            let _ = writeln!(out, "Example file {name}:\n{clipped}");
        }
        out
    }

    /// `api.md`: every registry function and type member, grouped by namespace.
    pub fn dump(&self) -> String {
        let mut out = String::from(
            "# kage API\n\nGenerated by `kage ref --dump`. Globals are namespaces: `history.ls(#{…})` calls `history.ls`. \
             The same functions run without Rhai through `kage call <fn> '<json>'`. Effects: `reads`, `mutates`, `sends`.\n",
        );
        let namespace = |e: &RefEntry| {
            e.name
                .split_once('.')
                .map_or("functions", |(n, _)| n)
                .to_owned()
        };
        let mut sections: Vec<String> = self
            .entries
            .iter()
            .filter(|e| e.kind == "fn")
            .map(namespace)
            .collect();
        sections.dedup();
        let _ = write!(
            out,
            "\nContents: {} · Types · Bundled examples\n",
            sections.join(" · ")
        );
        let mut last_ns = String::new();
        for e in self.entries.iter().filter(|e| e.kind == "fn") {
            let ns = namespace(e);
            if ns != last_ns {
                let _ = write!(out, "\n## {ns}\n");
                last_ns = ns;
            }
            let _ = write!(
                out,
                "\n### `{}`  [{}]\n\n{}\n",
                e.signature.trim_start_matches("fn "),
                e.effect,
                e.doc
            );
            if !e.example.is_empty() {
                let _ = write!(out, "\n```rhai\n{}\n```\n", e.example);
            }
        }
        out.push_str("\n## Types\n");
        for e in self.entries.iter().filter(|e| e.kind == "method") {
            let _ = write!(out, "\n- `{}`: {}\n", e.signature, e.doc);
        }
        out.push_str("\n## Bundled examples\n\n");
        for (name, _) in EXAMPLES {
            let _ = writeln!(out, "- `{name}`");
        }
        out
    }
}

fn write_full(out: &mut String, e: &RefEntry) {
    out.push_str(&e.signature);
    if !e.effect.is_empty() {
        let _ = write!(out, "  [{}]", e.effect);
    }
    out.push('\n');
    if !e.doc.is_empty() {
        out.push_str(&e.doc);
        out.push('\n');
    }
    if !e.example.is_empty() {
        let _ = writeln!(out, "Example: {}", e.example);
    }
}

fn first_sentence(doc: &str) -> &str {
    let line = doc.lines().next().unwrap_or_default().trim();
    for (i, ch) in line.char_indices() {
        if matches!(ch, '.' | '?' | '!') {
            let next = i + ch.len_utf8();
            if next == line.len() || line[next..].starts_with(char::is_whitespace) {
                return &line[..next];
            }
        }
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::Effect;

    fn sample_descs() -> Vec<FnDesc> {
        vec![
            FnDesc::new("history.ls", Effect::Reads)
                .doc("List recorded exchanges, newest first. Extra detail.")
                .opts(&[("host", "string", "host substring")]),
            FnDesc::new("history.get", Effect::Reads)
                .doc("Fetch one exchange from history. Includes metadata.")
                .arg("id", "string", "exchange id"),
            FnDesc::new("http.send", Effect::Sends)
                .doc("Send a request.")
                .arg("req", "Request", "request"),
        ]
    }

    #[test]
    fn exact_name_prints_only_that_entry() {
        let descs = sample_descs();
        let idx = RefIndex::build(descs.iter(), Vec::new());
        let out = idx.search("history.ls", 20);
        assert!(out.starts_with("fn history.ls("), "{out}");
        assert!(out.contains("host: string — host substring"), "{out}");
        assert!(!out.contains("history.get"), "{out}");
        assert!(!out.contains("http.send"), "{out}");
        assert!(!out.contains("---"), "{out}");
        assert!(!out.contains("Example file"), "{out}");
    }

    #[test]
    fn exact_name_hides_neither_overloads_nor_registry_functions() {
        let descs = [
            FnDesc::new("codec.bake", Effect::Reads).doc("Run a recipe."),
            FnDesc::new("secret.ls", Effect::Reads).doc("List secrets."),
            FnDesc::new("secret.set", Effect::Mutates).doc("Store a secret."),
        ];
        let stdlib = [
            ("bake", "bake(_: ?, _: array)"),
            ("totp", "totp(_: string)"),
            ("totp", "totp(_: string, _: int)"),
        ]
        .map(|(name, sig)| (name.to_owned(), sig.to_owned()));
        let idx = RefIndex::build(descs.iter(), stdlib.to_vec());
        assert_eq!(
            idx.search("totp", 20),
            "fn totp(_: string)\nfn totp(_: string, _: int)\n"
        );
        // Also the name of the type `Secret`.
        let out = idx.search("secret", 20);
        assert!(out.contains("fn secret.set("), "{out}");
        assert!(out.contains("fn secret.ls("), "{out}");
        assert!(idx.search("bake", 20).contains("fn codec.bake("));
    }

    #[test]
    fn non_exact_query_prints_top_full_and_rest_compact() {
        let descs = sample_descs();
        let idx = RefIndex::build(descs.iter(), Vec::new());
        let out = idx.search("history", 5);
        let (head, tail) = out.split_once("---\n").expect("separator after top hit");
        assert!(
            head.contains("  "),
            "top hit includes params/options:\n{head}"
        );
        let rest_lines: Vec<&str> = tail
            .split_once("---\n")
            .map_or(tail, |(r, _)| r)
            .lines()
            .collect();
        assert_eq!(rest_lines.len(), 1, "{out}");
        assert!(rest_lines[0].contains(" — "), "{out}");
        assert!(!rest_lines[0].contains("Extra detail."), "{out}");
        assert!(!rest_lines[0].contains("Includes metadata."), "{out}");
    }
}

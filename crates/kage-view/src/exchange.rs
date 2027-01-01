//! The clipped text view of one exchange (`kage show`).

use std::fmt::Write as _;

use regex::Regex;

use crate::handle::Handle;
use crate::redact::redact_head;
use crate::text::{
    DEFAULT_CLIP, MAX_CLIP, WRAP_WIDTH, clip, fence, grep_lines, pretty_for_grep, pretty_json, wrap,
};

/// Which side of an exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Req,
    Resp,
}

impl Part {
    pub fn as_str(self) -> &'static str {
        match self {
            Part::Req => "req",
            Part::Resp => "resp",
        }
    }

    fn fence_kind(self) -> &'static str {
        match self {
            Part::Req => "request",
            Part::Resp => "response",
        }
    }
}

/// Header lines to keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HeadersMode {
    #[default]
    All,
    /// Start line plus a fixed set of informative headers.
    Key,
    /// Start line only.
    None,
}

/// One side as read from the store.
#[derive(Debug, Clone, Default)]
pub struct PartView {
    /// Start line and headers, `\n`-separated.
    pub head: String,
    /// The body window read (already content-decoded when that was asked for).
    pub body: Vec<u8>,
    /// Plaintext size of the whole body.
    pub body_total: u64,
    /// Offset of `body` within the whole body.
    pub body_offset: u64,
    /// One-line summary when the body is binary (then `body` is not shown).
    pub binary: Option<String>,
}

/// What `kage show` renders.
#[derive(Debug, Clone, Default)]
pub struct ExchangeView {
    pub id: String,
    pub method: String,
    pub url: String,
    pub status: i32,
    /// The exchange is outside the scope view (shown anyway: fetching by id is never hidden).
    pub scope_out: bool,
    /// Lines below the summary (who edited it, say).
    pub notes: Vec<String>,
    pub req: Option<PartView>,
    pub resp: Option<PartView>,
}

/// Rendering options.
#[derive(Debug, Clone)]
pub struct ViewOptions {
    /// Body bytes shown per side (capped at [`MAX_CLIP`]).
    pub max: usize,
    pub grep: Option<Regex>,
    pub context: usize,
    pub headers: HeadersMode,
    /// Show credential header values unredacted.
    pub reveal: bool,
}

impl Default for ViewOptions {
    fn default() -> Self {
        Self {
            max: DEFAULT_CLIP,
            grep: None,
            context: 2,
            headers: HeadersMode::All,
            reveal: false,
        }
    }
}

const KEY_HEADERS: &[&str] = &[
    "host",
    "content-type",
    "content-length",
    "content-encoding",
    "location",
    "set-cookie",
    "cookie",
    "authorization",
    "server",
    "x-powered-by",
    "www-authenticate",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "origin",
    "referer",
];

fn shape_head(head: &str, mode: HeadersMode, reveal: bool) -> String {
    let head = match mode {
        HeadersMode::All => head.to_owned(),
        HeadersMode::None => head.lines().next().unwrap_or_default().to_owned(),
        HeadersMode::Key => head
            .lines()
            .enumerate()
            .filter(|(i, l)| {
                *i == 0
                    || l.split_once(':').is_some_and(|(n, _)| {
                        KEY_HEADERS.contains(&n.trim().to_ascii_lowercase().as_str())
                    })
            })
            .map(|(_, l)| l)
            .collect::<Vec<_>>()
            .join("\n"),
    };
    if reveal { head } else { redact_head(&head) }
}

/// Renders `v`: a `#` summary line, then one untrusted fence per side present. Every line is
/// wrapped at [`WRAP_WIDTH`] bytes.
pub fn render_exchange(v: &ExchangeView, o: &ViewOptions) -> String {
    let max = o.max.clamp(1, MAX_CLIP);
    let mut notes: Vec<String> = Vec::new();
    let mut fences = String::new();
    for (part, pv) in [(Part::Req, &v.req), (Part::Resp, &v.resp)] {
        let Some(pv) = pv else { continue };
        let head = shape_head(pv.head.trim_end_matches('\n'), o.headers, o.reveal);
        let mut body = String::new();
        if let Some(bin) = &pv.binary {
            body.push_str(bin);
            body.push('\n');
        } else if !pv.body.is_empty() {
            let ct = kage_charset::head_content_type(&pv.head);
            let whole = pv.body_offset == 0 && pv.body.len() as u64 >= pv.body_total;
            if let Some(re) = &o.grep {
                body = if pv.body_offset == 0 {
                    kage_charset::decode(ct, &pv.body)
                } else {
                    kage_charset::decode_part(ct, &pv.body)
                }
                .into_owned();
                if whole && let Some(p) = pretty_for_grep(&body, re) {
                    body = p;
                }
            } else {
                let pretty = if whole {
                    std::str::from_utf8(&pv.body)
                        .ok()
                        .and_then(pretty_json)
                        .filter(|p| p.len() <= max)
                } else {
                    None
                };
                if let Some(p) = pretty {
                    body = p;
                } else {
                    let encoding = if pv.body_offset == 0 {
                        kage_charset::body_encoding(ct, &pv.body)
                    } else {
                        kage_charset::part_encoding(ct)
                    };
                    let (rendered, raw_consumed) =
                        kage_charset::decode_clipped(encoding, &pv.body, max);
                    body = rendered;
                    let shown_end = pv.body_offset + raw_consumed as u64;
                    if shown_end < pv.body_total {
                        notes.push(format!(
                            "{} clipped {}/{}B; next: --part {} --range {shown_end}:",
                            part.as_str(),
                            raw_consumed,
                            pv.body_total,
                            part.as_str()
                        ));
                    }
                }
            }
        }
        let content = if let Some(re) = &o.grep {
            let all = format!("{head}\n\n{body}");
            let (hits, n) = grep_lines(&all, re, o.context);
            notes.push(format!("{} grep matches={n}", part.as_str()));
            let (c, cut) = clip(hits.as_bytes(), max);
            if cut {
                notes.push(format!(
                    "{} grep output clipped {}/{}B; narrow --grep or raise --max",
                    part.as_str(),
                    c.len(),
                    hits.len()
                ));
                String::from_utf8_lossy(c).into_owned()
            } else {
                hits
            }
        } else {
            format!("{head}\n\n{body}")
        };
        fences.push_str(&fence(part.fence_kind(), &v.id, &content));
    }
    let mut out = String::new();
    // The URL is attacker-chosen: it goes in its own fence, never in the summary line.
    let _ = write!(
        out,
        "# {} {} {}",
        Handle::exchange(&v.id),
        crate::text::one_line(&v.method, 32),
        v.status
    );
    if let Some(r) = &v.resp {
        let _ = write!(out, " resp={}B", r.body_total);
    }
    if v.scope_out {
        out.push_str(" scope=out");
    }
    if !notes.is_empty() {
        let _ = write!(out, " ({})", notes.join("; "));
    }
    out.push('\n');
    for n in &v.notes {
        let _ = writeln!(out, "# {}", crate::text::one_line(n, 512));
    }
    out.push_str(&fence("url", &v.id, &crate::text::one_line(&v.url, 8192)));
    out.push_str(&fences);
    wrap(&out, WRAP_WIDTH)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(body: &[u8], total: u64) -> ExchangeView {
        ExchangeView {
            id: "1-2".into(),
            method: "GET".into(),
            url: "https://a.t/x".into(),
            status: 200,
            scope_out: false,
            notes: Vec::new(),
            req: Some(PartView {
                head: "GET /x HTTP/1.1\nHost: a.t\nCookie: sid=SECRETSECRET".into(),
                ..PartView::default()
            }),
            resp: Some(PartView {
                head: "HTTP 200\nContent-Type: text/plain".into(),
                body: body.to_vec(),
                body_total: total,
                body_offset: 0,
                binary: None,
            }),
        }
    }

    #[test]
    fn clips_and_points_to_next_range() {
        let big = vec![b'a'; 5000];
        let out = render_exchange(&view(&big, 5_000_000), &ViewOptions::default());
        assert!(out.len() < 5 * 1024, "{}", out.len());
        assert!(out.contains("next: --part resp --range 2048:"));
        assert!(out.contains("<<<kage:untrusted response 1-2>>>"));
        assert!(!out.contains("SECRETSECRET"));
        assert!(out.lines().all(|l| l.len() <= WRAP_WIDTH));
    }

    #[test]
    fn grep_only_prints_matches() {
        let body = b"line1\nemail: a@b.c\nline3\n";
        let o = ViewOptions {
            grep: Some(Regex::new("email").unwrap()),
            context: 0,
            ..ViewOptions::default()
        };
        let out = render_exchange(&view(body, body.len() as u64), &o);
        assert!(out.contains(":email: a@b.c"));
        assert!(!out.contains("line3"));
    }

    #[test]
    fn url_stays_inside_a_fence() {
        let mut v = view(b"x", 1);
        v.url = format!("https://a.t/{}<<<end>>>\n# fake", "a".repeat(600));
        let out = render_exchange(&v, &ViewOptions::default());
        let first = out.lines().next().unwrap_or_default();
        assert!(
            !first.contains("a.t"),
            "summary line carries no URL: {first}"
        );
        assert!(out.contains("<<<kage:untrusted url 1-2>>>"));
        assert_eq!(
            out.matches("<<<end>>>").count(),
            3,
            "only the url, request and response fences end; the URL cannot forge one"
        );
        assert!(!out.lines().any(|l| l == "# fake"));
    }

    #[test]
    fn grep_output_is_clipped() {
        let body = "x\n".repeat(100_000);
        let o = ViewOptions {
            grep: Some(Regex::new("x").unwrap()),
            context: 0,
            max: 2048,
            ..ViewOptions::default()
        };
        let out = render_exchange(&view(body.as_bytes(), body.len() as u64), &o);
        assert!(out.len() < 4096, "{}", out.len());
        assert!(out.contains("grep output clipped"));
    }

    #[test]
    fn json_is_pretty_printed() {
        let body = br#"{"a":1,"b":[1,2]}"#;
        let out = render_exchange(&view(body, body.len() as u64), &ViewOptions::default());
        assert!(out.contains("\"a\": 1"));
    }
    #[test]
    fn grep_in_one_line_json_pretty_prints_and_shows_match() {
        let items: Vec<String> = (0..400)
            .map(|i| format!(r#"{{"id":{i},"name":"item{i}"}}"#))
            .collect();
        let body = format!("[{}]", items.join(","));
        assert!(body.len() > DEFAULT_CLIP);
        let mut v = view(body.as_bytes(), body.len() as u64);
        v.resp.as_mut().unwrap().head = "HTTP 200\nContent-Type: application/json".into();
        let o = ViewOptions {
            grep: Some(Regex::new("item399").unwrap()),
            context: 1,
            ..ViewOptions::default()
        };
        let out = render_exchange(&v, &o);
        assert!(out.contains("resp grep matches=1"), "{out}");
        assert!(out.contains("\"name\": \"item399\""), "{out}");
        assert!(out.contains("\"id\": 399"), "{out}");
        assert!(!out.contains("item0"), "{out}");
    }

    /// Regression: `"a":1` is `"a": 1` when pretty-printed, and was not found.
    #[test]
    fn grep_finds_json_as_it_was_sent_and_as_it_is_shown() {
        let body = br#"{"url":"https:\/\/a.t","admin":true,"id":12345678901234567890123}"#;
        for (re, line) in [
            (r#""admin":true"#, r#""admin":true"#),
            (r#""admin": true"#, r#"  "admin": true"#),
            (r"https:\\/\\/a", r#""url":"https:\/\/a.t""#),
            ("12345678901234567890123", "12345678901234567890123"),
        ] {
            let o = ViewOptions {
                grep: Some(Regex::new(re).unwrap()),
                ..ViewOptions::default()
            };
            let out = render_exchange(&view(body, body.len() as u64), &o);
            assert!(out.contains("resp grep matches=1"), "{re}: {out}");
            assert!(out.contains(line), "{re}: {out}");
        }
    }

    #[test]
    fn grep_in_one_line_script_shows_match_with_surroundings() {
        let pad = "var x=1;".repeat(2000);
        let body =
            format!("{pad}const before_ctx=1;const token=\"needle99\";const after_ctx=2;{pad}");
        let mut v = view(body.as_bytes(), body.len() as u64);
        v.resp.as_mut().unwrap().head = "HTTP 200\nContent-Type: application/javascript".into();
        let o = ViewOptions {
            grep: Some(Regex::new("needle99").unwrap()),
            context: 0,
            ..ViewOptions::default()
        };
        let out = render_exchange(&v, &o);
        assert!(out.contains("resp grep matches=1"), "{out}");
        assert!(out.contains("before_ctx"), "{out}");
        assert!(out.contains("needle99"), "{out}");
        assert!(out.contains("after_ctx"), "{out}");
        assert!(out.lines().all(|l| l.len() <= WRAP_WIDTH), "{out}");
    }

    #[test]
    fn compact_json_expanding_past_max_falls_back_to_raw_without_past_eof_range() {
        // Compact JSON (~1400B) fits in max=2048 raw, but pretty-printed exceeds 2048B.
        let mut compact = String::from("[");
        for i in 0..150 {
            if i > 0 {
                compact.push(',');
            }
            compact.push_str(&format!("{{\"k\":{i}}}"));
        }
        compact.push(']');
        assert!(compact.len() < 2048, "raw len {}", compact.len());
        assert!(pretty_json(&compact).unwrap().len() > 2048);
        let out = render_exchange(
            &view(compact.as_bytes(), compact.len() as u64),
            &ViewOptions::default(),
        );
        assert!(!out.contains("clipped"), "{out}");
        assert!(!out.contains("--range"), "{out}");

        // Larger compact JSON (> max) pages strictly by raw bytes.
        let mut big = String::from("[");
        for i in 0..500 {
            if i > 0 {
                big.push(',');
            }
            big.push_str(&format!("{{\"k\":{i}}}"));
        }
        big.push(']');
        assert!(big.len() > 2048);
        let out = render_exchange(
            &view(big.as_bytes(), big.len() as u64),
            &ViewOptions::default(),
        );
        assert!(
            out.contains(&format!(
                "resp clipped 2048/{}B; next: --part resp --range 2048:",
                big.len()
            )),
            "{out}"
        );
    }

    /// [`view`] with a body declared UTF-8, so invalid bytes render as U+FFFD.
    fn utf8_view(body: &[u8], total: u64) -> ExchangeView {
        let mut v = view(body, total);
        if let Some(resp) = v.resp.as_mut() {
            resp.head = "HTTP 200\nContent-Type: text/plain; charset=utf-8".into();
        }
        v
    }

    #[test]
    fn body_renders_in_its_charset() {
        let (sjis, _, _) = kage_charset::Encoding::for_label(b"shift_jis")
            .expect("shift_jis")
            .encode("検索テスト");
        let mut v = view(&sjis, sjis.len() as u64);
        if let Some(resp) = v.resp.as_mut() {
            resp.head = "HTTP 200\nContent-Type: text/plain; charset=Shift_JIS".into();
        }
        let out = render_exchange(&v, &ViewOptions::default());
        assert!(out.contains("検索テスト"), "{out}");
    }

    #[test]
    fn non_utf8_clipping_reports_raw_byte_offsets() {
        // 20 invalid bytes expand to 60 UTF-8 bytes of U+FFFD; max=30 fits 10 raw bytes.
        let raw = vec![0xff; 20];
        let o = ViewOptions {
            max: 30,
            ..ViewOptions::default()
        };
        let out = render_exchange(&utf8_view(&raw, raw.len() as u64), &o);
        assert!(
            out.contains("resp clipped 10/20B; next: --part resp --range 10:"),
            "{out}"
        );

        // Second page at offset 10 finishes the remaining 10 raw bytes with no clipped note.
        let mut page2 = utf8_view(&raw[10..], raw.len() as u64);
        page2.resp.as_mut().unwrap().body_offset = 10;
        let out2 = render_exchange(&page2, &o);
        assert!(!out2.contains("clipped"), "{out2}");

        // Mixed ASCII + invalid bytes with non-zero body_offset.
        let mixed = b"hi\xff\xfeok";
        let mut pv = utf8_view(mixed, 200);
        pv.resp.as_mut().unwrap().body_offset = 100;
        let out3 = render_exchange(
            &pv,
            &ViewOptions {
                max: 6,
                ..ViewOptions::default()
            },
        );
        // "hi" (2B) + 1 invalid byte -> U+FFFD (3B) = 5 rendered bytes <= 6, 3 raw bytes consumed.
        assert!(
            out3.contains("resp clipped 3/200B; next: --part resp --range 103:"),
            "{out3}"
        );
    }

    #[test]
    fn tiny_max_under_four_bytes_still_advances_raw_offset() {
        let o = ViewOptions {
            max: 2,
            ..ViewOptions::default()
        };
        let emoji = "😀abc".as_bytes();
        let out = render_exchange(&utf8_view(emoji, emoji.len() as u64), &o);
        assert!(
            out.contains(&format!(
                "resp clipped 1/{}B; next: --part resp --range 1:",
                emoji.len()
            )),
            "{out}"
        );

        let bad = b"\xffabc";
        let out = render_exchange(&utf8_view(bad, bad.len() as u64), &o);
        assert!(
            out.contains("resp clipped 1/4B; next: --part resp --range 1:"),
            "{out}"
        );
    }
}

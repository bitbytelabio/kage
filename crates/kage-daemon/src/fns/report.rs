//! `issue.report`: the findings as SARIF 2.1.0, JSON, Markdown, a self-contained HTML page or
//! that page printed to PDF by a headless browser, with CWE links and remediation.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kage_proxy::{IssueQuery, IssueRow, severity_rank};
use kage_scan::report::{SarifFinding, sarif};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::md_fence;
use serde_json::{Value, json};

use super::blocking;
use crate::daemon::Cx;
use crate::util::proxy_err;

fn cwes(i: &IssueRow) -> Vec<&str> {
    i.cwe
        .split(',')
        .map(|c| {
            let c = c.trim();
            if c.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("cwe-")) {
                &c[4..]
            } else {
                c
            }
        })
        .filter(|c| !c.is_empty() && c.bytes().all(|b| b.is_ascii_digit()))
        .collect()
}

fn cwe_url(c: &str) -> String {
    format!("https://cwe.mitre.org/data/definitions/{c}.html")
}

/// `rows` as a SARIF 2.1.0 log by kage.
fn sarif_log(rows: &[IssueRow]) -> Value {
    let cwe_ids: Vec<Vec<&str>> = rows.iter().map(cwes).collect();
    let findings: Vec<SarifFinding<'_>> = rows
        .iter()
        .zip(&cwe_ids)
        .map(|(i, cwe)| SarifFinding {
            id: i.id,
            rule: &i.rule,
            title: &i.title,
            detail: &i.detail,
            evidence: &i.evidence,
            remediation: &i.remediation,
            severity: &i.severity,
            confidence: &i.confidence,
            state: &i.state,
            url: &i.url,
            host: &i.host,
            exchange: &i.exchange,
            cwe,
        })
        .collect();
    sarif(
        &findings,
        "kage",
        env!("CARGO_PKG_VERSION"),
        "https://github.com/bitbytelabio/kage",
    )
}

fn plain(rows: &[IssueRow]) -> Value {
    let items: Vec<Value> = rows
        .iter()
        .map(|i| {
            json!({
                "id": i.id, "rule": i.rule, "title": i.title, "severity": i.severity,
                "confidence": i.confidence, "state": i.state, "source": i.source,
                "host": i.host, "url": i.url, "exchange": i.exchange,
                "cwe": cwes(i), "evidence": i.evidence, "detail": i.detail,
                "remediation": i.remediation, "note": i.note, "ts": i.ts,
            })
        })
        .collect();
    json!({"tool": "kage", "version": env!("CARGO_PKG_VERSION"), "issues": items})
}

fn counts(rows: &[IssueRow]) -> Vec<(&'static str, usize)> {
    ["critical", "high", "medium", "low", "info"]
        .into_iter()
        .map(|s| (s, rows.iter().filter(|i| i.severity == s).count()))
        .collect()
}

/// Markdown text in a table cell or a heading: one line, pipes escaped.
fn md_inline(s: &str) -> String {
    kage_view::one_line(s, 300).replace('|', "\\|")
}

/// A URL inside inline code: backticks and control characters (newlines) percent-encoded.
fn md_code(s: &str) -> String {
    use std::fmt::Write as _;
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '`' => o.push_str("%60"),
            // Cc is at most U+009F: two hex digits.
            c if c.is_control() => {
                let _ = write!(o, "%{:02X}", u32::from(c));
            }
            c => o.push(c),
        }
    }
    o
}

fn markdown(rows: &[IssueRow]) -> String {
    let mut out = String::from("# kage findings\n\n| Severity | Count |\n|---|---|\n");
    for (s, n) in counts(rows) {
        out.push_str(&format!("| {s} | {n} |\n"));
    }
    out.push_str("\n| # | Severity | Title | Host | CWE |\n|---|---|---|---|---|\n");
    for i in rows {
        let cwe = cwes(i)
            .iter()
            .map(|c| format!("[CWE-{c}]({})", cwe_url(c)))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!(
            "| {} | {} | {} | {} | {cwe} |\n",
            i.id,
            i.severity,
            md_inline(&i.title),
            md_inline(&i.host)
        ));
    }
    for i in rows {
        out.push_str(&format!("\n## {}. {}\n\n", i.id, md_inline(&i.title)));
        out.push_str(&format!(
            "- Severity: {} ({} confidence), state {}\n- URL: `{}`\n",
            i.severity,
            i.confidence,
            i.state,
            md_code(&i.url)
        ));
        if !i.exchange.is_empty() {
            out.push_str(&format!("- Exchange: `kage://ex/{}`\n", i.exchange));
        }
        let issue_cwes = cwes(i);
        if !issue_cwes.is_empty() {
            out.push_str(&format!(
                "- CWE: {}\n",
                issue_cwes
                    .iter()
                    .map(|c| format!("[CWE-{c}]({})", cwe_url(c)))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        for (label, text) in [
            ("Detail", &i.detail),
            ("Evidence", &i.evidence),
            ("Remediation", &i.remediation),
            ("Note", &i.note),
        ] {
            if !text.is_empty() {
                let fence = md_fence(text);
                out.push_str(&format!("\n**{label}**\n\n{fence}\n{text}\n{fence}\n"));
            }
        }
    }
    out
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

fn html(rows: &[IssueRow]) -> String {
    let mut out = String::from(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>kage findings</title>\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\
         <style>body{font:14px system-ui,sans-serif;max-width:960px;margin:2em auto;padding:0 1em}\
         table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px;text-align:left}\
         pre{background:#f4f4f4;padding:8px;overflow:auto;white-space:pre-wrap}\
         .critical,.high{color:#b00}.medium{color:#c60}.low{color:#06c}</style></head><body><h1>kage findings</h1><table><tr><th>Severity</th><th>Count</th></tr>",
    );
    for (s, n) in counts(rows) {
        out.push_str(&format!("<tr><td class=\"{s}\">{s}</td><td>{n}</td></tr>"));
    }
    out.push_str("</table>");
    for i in rows {
        let sev = esc(&i.severity);
        out.push_str(&format!(
            "<h2 id=\"i{0}\">{0}. {1}</h2><p><b class=\"{sev}\">{sev}</b> ({2} confidence), state {3}<br>URL: <code>{4}</code>",
            i.id,
            esc(&i.title),
            esc(&i.confidence),
            esc(&i.state),
            esc(&i.url)
        ));
        if !i.exchange.is_empty() {
            out.push_str(&format!(
                "<br>Exchange: <code>kage://ex/{}</code>",
                esc(&i.exchange)
            ));
        }
        let issue_cwes = cwes(i);
        if !issue_cwes.is_empty() {
            let links: Vec<String> = issue_cwes
                .iter()
                .map(|c| format!("<a href=\"{}\">CWE-{}</a>", esc(&cwe_url(c)), esc(c)))
                .collect();
            out.push_str(&format!("<br>CWE: {}", links.join(", ")));
        }
        out.push_str("</p>");
        for (label, text) in [
            ("Detail", &i.detail),
            ("Evidence", &i.evidence),
            ("Remediation", &i.remediation),
            ("Note", &i.note),
        ] {
            if !text.is_empty() {
                out.push_str(&format!("<h3>{label}</h3><pre>{}</pre>", esc(text)));
            }
        }
    }
    out.push_str("</body></html>\n");
    out
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("issue.report", Effect::Mutates)
            .dynamic_effect(|v| {
                if v.get("out").is_some_and(|o| !o.is_null()) {
                    Effect::Mutates
                } else {
                    Effect::Reads
                }
            })
            .doc("Renders findings as sarif (2.1.0), json, md (default), html or pdf (needs out and a browser profile). Most severe first; omits false positives unless fp=true. Writes to out (inside the project) or returns {format, issues, text}.")
            .example(r#"issue.report(#{format: "sarif", severity: "medium", out: "findings.sarif"})"#)
            .returns("map")
            .opts(&[
                ("format", "string", "sarif, json, md (default), markdown, html or pdf"),
                ("browser", "string", "pdf: browser profile name (default: session's)"),
                ("out", "path", "destination file inside the project (required for pdf)"),
                ("host", "string", "exact host filter"),
                ("severity", "string", "minimum: info, low, medium, high or critical"),
                ("state", "string", "new, confirmed, false_positive, fixed, reported or open"),
                ("source", "string", "passive, active, authz or agent"),
                ("scope", "string", "in (default) or all"),
                ("fp", "bool", "include false positives (default false)"),
            ])
            .enum_values("format", &["sarif", "json", "md", "markdown", "html", "pdf"])
            .enum_values("severity", &["info", "low", "medium", "high", "critical"])
            .enum_values("state", &["new", "confirmed", "false_positive", "fixed", "reported", "open"])
            .enum_values("scope", &["in", "all"]),
        |cx: Cx, v| async move {
            let a = Args::new("issue.report", &v);
            let format = a.str_or("format", "md").to_ascii_lowercase();
            if format == "pdf" {
                let out = a.str("out").ok_or_else(|| {
                    CallError::usage("format=pdf needs out=PATH (a PDF is binary)")
                        .with_hint("pass out: \"report.pdf\" (inside the project)")
                })?;
                let profile = a
                    .str("browser")
                    .or_else(|| cx.browser.as_deref().map(str::to_owned))
                    .ok_or_else(|| {
                        CallError::usage("format=pdf needs browser=PROFILE: the browser profile that renders it")
                            .with_hint("kage browser new report; kage issue report --format pdf --browser report --out report.pdf")
                    })?;
                let (cx2, v2) = (cx.clone(), v.clone());
                let rows = tokio::task::spawn_blocking(move || report_rows(&cx2, &Args::new("issue.report", &v2)))
                    .await
                    .map_err(|e| CallError::runtime(e.to_string()))??;
                let pdf = render_pdf(&cx, &profile, &html(&rows)).await?;
                let (cx2, n, bytes) = (cx.clone(), rows.len(), pdf.len());
                let path = tokio::task::spawn_blocking(move || crate::confine::write_confined(&cx2.d, &out, &pdf, "out"))
                    .await
                    .map_err(|e| CallError::runtime(e.to_string()))??;
                return Ok(json!({"out": path.display().to_string(), "format": "pdf", "issues": n, "bytes": bytes}));
            }
            blocking(cx, move |cx| {
                let a = Args::new("issue.report", &v);
                let rows = report_rows(&cx, &a)?;
                let text = match format.as_str() {
                    "sarif" => serde_json::to_string_pretty(&sarif_log(&rows)).unwrap_or_default(),
                    "json" => serde_json::to_string_pretty(&plain(&rows)).unwrap_or_default(),
                    "md" | "markdown" => markdown(&rows),
                    "html" => html(&rows),
                    o => {
                        return Err(CallError::usage(format!(
                            "format must be sarif, json, md, html or pdf, got {o:?}"
                        ))
                        .with_hint("use one of: sarif, json, md, html, pdf"));
                    }
                };
                match a.str("out") {
                    Some(path) => {
                        let out = crate::confine::write_confined(&cx.d, &path, text.as_bytes(), "out")?;
                        Ok(json!({"out": out.display().to_string(), "format": format, "issues": rows.len(), "bytes": text.len()}))
                    }
                    None => Ok(json!({"format": format, "issues": rows.len(), "text": text})),
                }
            })
            .await
        },
    );
}

/// The issues a report lists, most severe first.
fn report_rows(cx: &Cx, a: &Args<'_>) -> Result<Vec<IssueRow>, CallError> {
    let q = IssueQuery {
        host: a.str("host"),
        min_severity: a.str("severity"),
        state: a.str("state"),
        source: a.str("source"),
        in_scope: a.str("scope").map_or_else(
            || cx.s.setting("scope").as_deref() != Some("all"),
            |s| s != "all",
        ),
        after: 0,
        limit: 100_000,
    };
    let mut rows = cx.d.traffic.issues(&q).map_err(proxy_err)?;
    if !a.bool("fp")? && q.state.as_deref() != Some("false_positive") {
        rows.retain(|i| i.state != "false_positive");
    }
    rows.sort_by(|x, y| {
        severity_rank(&y.severity)
            .cmp(&severity_rank(&x.severity))
            .then(x.id.cmp(&y.id))
    });
    if !cx.s.reveal_always() {
        let pairs = cx.d.mask_pairs(&cx.s);
        if !pairs.is_empty() {
            mask_rows(&mut rows, &pairs);
        }
    }
    Ok(rows)
}

/// Masks vault values across every free-text field of `rows`.
fn mask_rows(rows: &mut [IssueRow], pairs: &[(String, String)]) {
    for r in rows {
        r.title = crate::daemon::mask_text(&r.title, pairs);
        r.host = crate::daemon::mask_text(&r.host, pairs);
        r.url = crate::daemon::mask_text_with_url(&r.url, pairs);
        r.evidence = crate::daemon::mask_text(&r.evidence, pairs);
        r.detail = crate::daemon::mask_text(&r.detail, pairs);
        r.note = crate::daemon::mask_text(&r.note, pairs);
        r.remediation = crate::daemon::mask_text(&r.remediation, pairs);
    }
}

/// `html` printed to PDF in a fresh context of browser profile `profile` (started headless
/// when it is not running).
async fn render_pdf(cx: &Cx, profile: &str, html: &str) -> Result<Vec<u8>, CallError> {
    let run = super::browser::start(cx, profile, Some(false), Some(false), false).await?;
    let ctx = super::browser_login::BrowserCtx::open(&run).await?;
    let printed = async {
        let tree = run
            .call(Some(&ctx.sid), "Page.getFrameTree", json!({}))
            .await?;
        let frame = tree["frameTree"]["frame"]["id"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        run.call(
            Some(&ctx.sid),
            "Page.setDocumentContent",
            json!({"frameId": frame, "html": html}),
        )
        .await?;
        run.call(
            Some(&ctx.sid),
            "Page.printToPDF",
            json!({"printBackground": true, "preferCSSPageSize": true}),
        )
        .await
    }
    .await;
    ctx.close(&run).await;
    let v = printed.map_err(|e| {
        super::browser::browser_err(e).with_hint(
            "issue.report format=pdf renders in a headless browser: kage browser stop NAME and retry",
        )
    })?;
    decode_pdf(&v)
}

/// Decodes CDP `Page.printToPDF`'s base64 `data`, rejecting missing or empty output.
fn decode_pdf(v: &Value) -> Result<Vec<u8>, CallError> {
    let encoded = v["data"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CallError::runtime("printToPDF returned no data"))?;
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|e| CallError::runtime(format!("printToPDF: {e}")))?;
    if bytes.is_empty() {
        return Err(CallError::runtime("printToPDF returned no data"));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issue(id: i64, sev: &str, cwe: &str) -> IssueRow {
        IssueRow {
            id,
            rule: format!("r{id}"),
            severity: sev.to_owned(),
            confidence: "firm".to_owned(),
            title: format!("<t{id}>|x"),
            url: "https://h/a?b=1".to_owned(),
            cwe: cwe.to_owned(),
            remediation: "fix it".to_owned(),
            evidence: "<script>".to_owned(),
            state: "new".to_owned(),
            ..IssueRow::default()
        }
    }

    #[test]
    fn md_url_stays_inline() {
        let mut e = issue(3, "low", "");
        e.url = "https://h/\n# injected".into();
        let m = markdown(&[e]);
        assert!(m.contains("`https://h/%0A# injected`"), "{m}");
        assert!(!m.contains("\n# injected"), "{m}");
    }

    #[test]
    fn html_and_markdown_escape_issue_text() {
        let h = html(&[issue(1, "high", "79")]);
        assert!(
            !h.contains("<script>") && h.contains("&lt;script&gt;") && h.contains("&lt;t1&gt;"),
            "{h}"
        );
        let mut evil = issue(2, "low", "79|x](javascript:1)");
        evil.evidence = "a\n`````\n# injected".to_owned();
        let m = markdown(&[evil]);
        assert!(m.contains("``````\na\n`````\n# injected\n``````"), "{m}");
        assert!(!m.contains("javascript"), "{m}");
        let m = markdown(&[issue(1, "high", "79,20")]);
        assert!(
            m.contains("<t1>\\|x")
                && m.contains("[CWE-20](https://cwe.mitre.org/data/definitions/20.html)"),
            "{m}"
        );
    }

    #[test]
    fn cwes_handles_prefixed_ids_and_skips_blank_cwe_lines() {
        let prefixed = issue(1, "high", "CWE-79, cwe-89, Cwe-20, 352");
        assert_eq!(cwes(&prefixed), ["79", "89", "20", "352"]);

        let s = sarif_log(std::slice::from_ref(&prefixed));
        let rule = &s["runs"][0]["tool"]["driver"]["rules"][0];
        assert_eq!(
            rule["properties"]["tags"],
            json!([
                "security",
                "external/cwe/cwe-79",
                "external/cwe/cwe-89",
                "external/cwe/cwe-20",
                "external/cwe/cwe-352"
            ])
        );
        assert_eq!(
            rule["helpUri"],
            "https://cwe.mitre.org/data/definitions/79.html"
        );
        assert_eq!(
            plain(std::slice::from_ref(&prefixed))["issues"][0]["cwe"],
            json!(["79", "89", "20", "352"])
        );

        let m = markdown(std::slice::from_ref(&prefixed));
        assert!(
            m.contains("- CWE: [CWE-79](https://cwe.mitre.org/data/definitions/79.html), [CWE-89](https://cwe.mitre.org/data/definitions/89.html)"),
            "{m}"
        );
        let h = html(std::slice::from_ref(&prefixed));
        assert!(
            h.contains(
                "<br>CWE: <a href=\"https://cwe.mitre.org/data/definitions/79.html\">CWE-79</a>"
            ),
            "{h}"
        );

        let invalid = issue(2, "low", "CWE-, CWE-abc, not-a-cwe");
        assert!(cwes(&invalid).is_empty());
        let m_inv = markdown(std::slice::from_ref(&invalid));
        assert!(
            !m_inv.contains("- CWE:"),
            "must not render blank CWE line: {m_inv}"
        );
        let h_inv = html(std::slice::from_ref(&invalid));
        assert!(
            !h_inv.contains("<br>CWE:"),
            "must not render blank CWE line: {h_inv}"
        );
    }

    #[test]
    fn decode_pdf_rejects_missing_empty_and_bad_base64() {
        for v in [json!({}), json!({"data": null}), json!({"data": ""})] {
            let err = decode_pdf(&v).expect_err("missing/empty data must fail");
            assert_eq!(err.code, "runtime");
            assert_eq!(err.message, "printToPDF returned no data");
        }
        let err = decode_pdf(&json!({"data": "not!base64"})).expect_err("bad base64");
        assert_eq!(err.code, "runtime");
        assert!(err.message.starts_with("printToPDF: "), "{}", err.message);

        let ok = decode_pdf(&json!({"data": STANDARD.encode(b"%PDF-1.4\n")})).expect("valid pdf");
        assert_eq!(ok, b"%PDF-1.4\n");
    }

    #[tokio::test]
    async fn issue_report_out_masks_vault_secrets_across_all_formats_under_reveal_never() {
        let td = super::super::http::test_support::TestDaemon::new("report-mask-out");
        let secret = "sk_live_report_999";
        td.cx
            .d
            .vault
            .secret_set(None, "token", "rep_secret", secret.as_bytes(), &json!({}))
            .expect("secret");
        let id = td
            .cx
            .d
            .traffic
            .issue_add(&kage_proxy::NewIssue {
                source: "agent".into(),
                rule: "agent".into(),
                severity: "high".into(),
                confidence: "certain".into(),
                title: format!("Leak {secret}"),
                host: format!("{secret}.test"),
                url: format!("https://t.test/?k={secret}"),
                exchange: String::new(),
                evidence: format!("ev={secret}"),
                detail: format!("det={secret}"),
                session: td.cx.s.id.clone(),
                dedup: "rep-mask-1".into(),
                cwe: "200".into(),
                remediation: format!("rotate {secret}"),
            })
            .expect("issue_add")
            .expect("issue id");
        td.cx
            .d
            .traffic
            .issue_set(id, None, None, None, Some(&format!("note={secret}")))
            .expect("issue_set note");

        td.cx
            .s
            .settings
            .lock()
            .unwrap()
            .insert("vault.reveal".into(), "never".into());

        for (fmt, file) in [
            ("md", "r.md"),
            ("json", "r.json"),
            ("sarif", "r.sarif"),
            ("html", "r.html"),
        ] {
            let res = td
                .call(
                    "issue.report",
                    json!({"format": fmt, "out": file, "scope": "all"}),
                )
                .await
                .expect("issue.report --out");
            let out_path = res["out"].as_str().expect("out path");
            let contents = std::fs::read_to_string(out_path).expect("read report file");
            assert!(
                !contents.contains(secret),
                "{fmt} report file leaked vault secret:\n{contents}"
            );
            assert!(
                contents.contains("‹"),
                "{fmt} report file missing mask:\n{contents}"
            );
        }

        // Under vault.reveal=always, plaintext appears in the written report.
        td.cx
            .s
            .settings
            .lock()
            .unwrap()
            .insert("vault.reveal".into(), "always".into());
        let res = td
            .call(
                "issue.report",
                json!({"format": "md", "out": "r-rev.md", "scope": "all"}),
            )
            .await
            .expect("issue.report revealed");
        let contents = std::fs::read_to_string(res["out"].as_str().unwrap()).expect("read");
        assert!(contents.contains(secret), "{contents}");
    }
}

//! The registry: every domain function `kaged` serves through `Call`, `exec` and `ref`.

mod active;
mod api;
pub(crate) mod audit;
pub(crate) mod browser;
pub(crate) mod browser_login;
pub(crate) mod captcha;
mod codec;
mod compare;
mod config;
mod crawl;
mod crawl_browser;
pub(crate) mod environment;
pub(crate) mod expand;
mod files;
pub(crate) mod history;
pub(crate) mod http;
pub(crate) mod icpt;
mod intruder;
pub(crate) mod issues;
pub(crate) mod jobs;
pub(crate) mod listen;
pub(crate) mod mail;
pub(crate) mod net;
pub(crate) mod oast;
mod organizer;
pub(crate) mod pack;
mod payloads;
pub(crate) mod persona;
pub(crate) mod pool;
mod porting;
pub(crate) mod redirects;
mod report;
pub(crate) mod rewrite;
mod scope;
pub(crate) mod seq;
mod session;
mod snippet;
pub(crate) mod tap;
pub(crate) mod vault;
mod wireguard;
pub(crate) mod ws;

use kage_rpc::exit;
use kage_script::{Args, CallError, Effect, FnDesc, Registry, registry::CallGuard};
use serde_json::Value;

use crate::daemon::Cx;

/// Functions whose purpose is to return vault plaintext (or live OTP secrets).
const REVEALS: &[&str] = &[
    "account.reveal",
    "account.totp",
    "account.hotp",
    "vault.reveal",
    "passkey.export",
    "pack.export",
    // A pack of every exchange, unredacted, in <project>/backups/.
    "pack.backup",
    // Recorded credentials and bodies, unredacted, in a file or a replayable snippet.
    "export.har",
    "export.snippet",
    // Un-masks recorded traffic holding what scripts derived from secrets.
    "secret.forget_derived",
    // Page script and raw CDP results carry unredacted cookies and storage.
    "browser.eval",
    "browser.cdp",
];

/// Whether calling `fn_name` with `args` reveals vault or credential plaintext.
pub(crate) fn is_reveal(fn_name: &str, args: &Value) -> bool {
    let a = Args::new(fn_name, args);
    REVEALS.contains(&fn_name)
        || a.flag("reveal")
        || a.flag("include_secrets")
        || (fn_name == "seq.analyze" && seq::reads_traffic(args))
}

/// Session policy guard checked before every registry call (RPC, `exec`, `job.start script`).
/// A paused job's sends wait for it to resume (or fail when it is cancelled), whichever
/// function sends: `http.send` and the rest alike.
pub(crate) fn call_gate() -> kage_script::registry::CallGate<Cx> {
    std::sync::Arc::new(|cx: &Cx, effect: Effect| {
        if effect != Effect::Sends {
            return None;
        }
        let j = cx.job.as_ref().filter(|j| j.is_paused())?.clone();
        Some(Box::pin(async move { j.gate().await }))
    })
}

pub(crate) fn call_guard() -> CallGuard<Cx> {
    std::sync::Arc::new(|cx: &Cx, desc: &FnDesc, args: &Value| {
        let effect = desc.effect_of(args);
        if cx.s.ro && effect != Effect::Reads {
            return Err(CallError::new(
                "read_only",
                format!("{} {} in a read-only session", desc.name, effect.as_str()),
                exit::DAEMON,
            ));
        }
        let reveals = is_reveal(&desc.name, args);
        if cx.s.ro && reveals {
            return Err(CallError::new(
                "read_only",
                format!(
                    "{} reveals vault values: not in a read-only session",
                    desc.name
                ),
                exit::DAEMON,
            ));
        }
        if reveals && cx.s.reveal_never() {
            return Err(CallError::new(
                "reveal_denied",
                format!(
                    "{} reveals vault values: this session set vault.reveal=never",
                    desc.name
                ),
                exit::DAEMON,
            )
            .with_hint(
                "clear it with `kage session set vault.reveal=` to allow audited per-call reveals",
            ));
        }
        Ok(())
    })
}

/// Builds the full registry.
pub(crate) fn build() -> Registry<Cx> {
    let mut r = Registry::new();
    history::register(&mut r);
    codec::register(&mut r);
    scope::register(&mut r);
    session::register(&mut r);
    config::register(&mut r);
    http::register(&mut r);
    icpt::register(&mut r);
    persona::register(&mut r);
    vault::register(&mut r);
    oast::register(&mut r);
    mail::register(&mut r);
    jobs::register(&mut r);
    intruder::register(&mut r);
    issues::register(&mut r);
    browser::register(&mut r);
    browser_login::register(&mut r);
    captcha::register(&mut r);
    pack::register(&mut r);
    seq::register(&mut r);
    active::register(&mut r);
    api::register(&mut r);
    audit::register(&mut r);
    report::register(&mut r);
    porting::register(&mut r);
    rewrite::register(&mut r);
    ws::register(&mut r);
    tap::register(&mut r);
    net::register(&mut r);
    wireguard::register(&mut r);
    pool::register(&mut r);
    organizer::register(&mut r);
    snippet::register(&mut r);
    environment::register(&mut r);
    files::register(&mut r);
    compare::register(&mut r);
    listen::register(&mut r);
    r
}

/// Runs a blocking (store) handler on the blocking pool.
pub(crate) async fn blocking<F>(cx: Cx, f: F) -> Result<Value, CallError>
where
    F: FnOnce(Cx) -> Result<Value, CallError> + Send + 'static,
{
    tokio::task::spawn_blocking(move || f(cx))
        .await
        .map_err(|e| CallError::runtime(format!("handler panicked: {e}")))?
}

#[cfg(test)]
mod tests {
    use kage_script::FnDesc;
    use serde_json::json;

    fn skip_string(b: &[u8], i: &mut usize) {
        let quote = b[*i];
        *i += 1;
        while *i < b.len() {
            if b[*i] == b'\\' {
                *i = (*i + 2).min(b.len());
            } else if b[*i] == quote {
                *i += 1;
                return;
            } else {
                *i += 1;
            }
        }
    }

    fn skip_comment(b: &[u8], i: &mut usize) -> bool {
        if b[*i..].starts_with(b"//") {
            while *i < b.len() && b[*i] != b'\n' {
                *i += 1;
            }
            true
        } else if b[*i..].starts_with(b"/*") {
            *i += 2;
            while *i + 1 < b.len() && !b[*i..].starts_with(b"*/") {
                *i += 1;
            }
            *i = (*i + 2).min(b.len());
            true
        } else {
            false
        }
    }

    fn skip_trivia(b: &[u8], i: &mut usize, skip_commas: bool) {
        while *i < b.len() {
            if b[*i].is_ascii_whitespace() || (skip_commas && b[*i] == b',') {
                *i += 1;
            } else if !skip_comment(b, i) {
                break;
            }
        }
    }

    fn call_args(src: &str, open: usize) -> Result<(Vec<&str>, usize), String> {
        let b = src.as_bytes();
        let mut i = open + 1;
        let mut start = i;
        let (mut parens, mut brackets, mut braces) = (0usize, 0usize, 0usize);
        let mut args = Vec::new();
        while i < b.len() {
            if matches!(b[i], b'"' | b'\'' | b'`') {
                skip_string(b, &mut i);
                continue;
            }
            if skip_comment(b, &mut i) {
                continue;
            }
            match b[i] {
                b'(' => parens += 1,
                b'[' => brackets += 1,
                b'{' => braces += 1,
                b']' => brackets = brackets.saturating_sub(1),
                b'}' => braces = braces.saturating_sub(1),
                b',' if parens == 0 && brackets == 0 && braces == 0 => {
                    let arg = src[start..i].trim();
                    if !arg.is_empty() {
                        args.push(arg);
                    }
                    start = i + 1;
                }
                b')' if parens == 0 && brackets == 0 && braces == 0 => {
                    let arg = src[start..i].trim();
                    if !arg.is_empty() {
                        args.push(arg);
                    }
                    return Ok((args, i + 1));
                }
                b')' => parens = parens.saturating_sub(1),
                _ => {}
            }
            i += 1;
        }
        Err("unclosed '('".to_owned())
    }

    fn map_keys(map_src: &str) -> Result<Vec<&str>, String> {
        let inner = map_src
            .strip_prefix("#{")
            .and_then(|s| s.strip_suffix('}'))
            .ok_or_else(|| format!("not a map literal: {map_src}"))?;
        let b = inner.as_bytes();
        let mut i = 0;
        let mut keys = Vec::new();
        loop {
            skip_trivia(b, &mut i, true);
            if i >= b.len() {
                break;
            }
            let key = if b[i] == b'"' {
                let start = i + 1;
                skip_string(b, &mut i);
                let end = i.saturating_sub(1).max(start);
                &inner[start..end]
            } else {
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                if i == start {
                    return Err(format!("expected map key near {:?}", &inner[i..]));
                }
                &inner[start..i]
            };
            keys.push(key);
            skip_trivia(b, &mut i, false);
            if b.get(i) != Some(&b':') {
                return Err(format!("expected ':' after key {key:?} in {map_src}"));
            }
            i += 1;
            let (mut parens, mut brackets, mut braces) = (0usize, 0usize, 0usize);
            while i < b.len() {
                if matches!(b[i], b'"' | b'\'' | b'`') {
                    skip_string(b, &mut i);
                    continue;
                }
                if skip_comment(b, &mut i) {
                    continue;
                }
                match b[i] {
                    b'(' => parens += 1,
                    b')' => parens = parens.saturating_sub(1),
                    b'[' => brackets += 1,
                    b']' => brackets = brackets.saturating_sub(1),
                    b'{' => braces += 1,
                    b'}' => braces = braces.saturating_sub(1),
                    b',' if parens == 0 && brackets == 0 && braces == 0 => {
                        i += 1;
                        break;
                    }
                    _ => {}
                }
                i += 1;
            }
        }
        Ok(keys)
    }

    fn check_example_calls(desc: &FnDesc, problems: &mut Vec<String>) {
        let src = desc.example;
        let b = src.as_bytes();
        let needle = desc.name.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if matches!(b[i], b'"' | b'\'' | b'`') {
                skip_string(b, &mut i);
                continue;
            }
            if skip_comment(b, &mut i) {
                continue;
            }
            let prev_ok =
                i == 0 || !(b[i - 1].is_ascii_alphanumeric() || matches!(b[i - 1], b'_' | b'.'));
            if prev_ok && b[i..].starts_with(needle) {
                let mut open = i + needle.len();
                while open < b.len() && b[open].is_ascii_whitespace() {
                    open += 1;
                }
                if b.get(open) == Some(&b'(') {
                    match call_args(src, open) {
                        Ok((args, end)) => {
                            if args.len() > desc.params.len() {
                                problems.push(format!(
                                    "{}: example passes {} args, max is {} ({src})",
                                    desc.name,
                                    args.len(),
                                    desc.params.len()
                                ));
                            }
                            for (param, arg) in desc.params.iter().zip(&args) {
                                if param.flatten {
                                    if arg.starts_with("#{") && arg.ends_with('}') {
                                        match map_keys(arg) {
                                            Ok(keys) => {
                                                for k in keys {
                                                    if !desc.options.iter().any(|(o, _, _)| *o == k)
                                                    {
                                                        problems.push(format!(
                                                            "{}: example passes undeclared option `{k}` ({src})",
                                                            desc.name
                                                        ));
                                                    }
                                                }
                                            }
                                            Err(e) => problems.push(format!(
                                                "{}: could not parse options map: {e}",
                                                desc.name
                                            )),
                                        }
                                    }
                                } else if arg.starts_with("#{")
                                    && arg.ends_with('}')
                                    && !matches!(param.ty, "map" | "any")
                                {
                                    problems.push(format!(
                                        "{}: example passes map literal to non-map parameter `{}` ({})",
                                        desc.name, param.name, param.ty
                                    ));
                                }
                            }
                            i = end;
                            continue;
                        }
                        Err(e) => {
                            problems.push(format!("{}: {e} in example {src}", desc.name));
                        }
                    }
                }
            }
            i += 1;
        }
    }

    #[test]
    fn browser_eval_and_cdp_are_reveals() {
        assert!(super::is_reveal("browser.eval", &json!({})));
        assert!(super::is_reveal("browser.cdp", &json!({})));
        assert!(!super::is_reveal("browser.ls", &json!({})));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_listed_function_has_a_valid_example() {
        let td = super::http::test_support::TestDaemon::new("fn-examples");
        let descs: Vec<FnDesc> = super::build().descs().cloned().collect();
        let d = std::sync::Arc::clone(&td.cx.d);
        let exec_cx = td.cx.clone();
        let problems = tokio::task::spawn_blocking(move || {
            let opts = kage_script::engine::ExecOptions::default();
            let print: std::sync::Arc<dyn Fn(String) + Send + Sync> = std::sync::Arc::new(|_| {});
            let mut problems = Vec::new();
            for desc in &descs {
                if desc.example.is_empty() {
                    problems.push(format!("{}: missing .example(...)", desc.name));
                    continue;
                }
                let mut state = kage_script::engine::SessionState::default();
                let src = format!("return;\n{}", desc.example);
                if let Err(e) = d.engine.exec(
                    &mut state,
                    exec_cx.clone(),
                    &src,
                    &opts,
                    std::sync::Arc::clone(&print),
                ) {
                    problems.push(format!(
                        "{}: example failed to compile ({}): {} — {}",
                        desc.name, e.code, e.message, desc.example
                    ));
                }
                check_example_calls(desc, &mut problems);
            }
            problems
        })
        .await
        .expect("join");
        assert!(
            problems.is_empty(),
            "function example problems:\n{}",
            problems.join("\n")
        );
    }
}

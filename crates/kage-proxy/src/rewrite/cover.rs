//! Messages held in Intercept: shown without what sensitive rules wrote, sent with it.

use std::str::FromStr as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::Uri;
use http::uri::PathAndQuery;
use kage_engine::uri_host_port;
use kage_rewrite::{FIELD_RESPONSE, FIELD_TARGET};

use crate::intercept::{InterceptEdit, InterceptItem, InterceptPhase, body_text};
use crate::rewrite::edits::FlowEdits;
use crate::rewrite::holes;
use crate::rewrite::mask::{MASK, MASK_HOST, MASK_PATH, header_tainted, mask_url};
use crate::rewrite::secrets::Secrets;

type Fields = Vec<(String, String)>;

/// What a held message holds behind the placeholders it is shown with.
pub(crate) struct Cover {
    shown: Shown,
    /// As it goes out.
    real: Shown,
    /// As the client sent it, for a request the person moves elsewhere: what a rule wrote goes
    /// only where the rule sent it.
    client: Option<Shown>,
}

#[derive(Clone)]
struct Shown {
    method: String,
    url: String,
    headers: Fields,
    body: Vec<u8>,
}

fn body_of(text: &str, base64: bool) -> Vec<u8> {
    if base64 {
        STANDARD.decode(text.trim()).unwrap_or_default()
    } else {
        text.as_bytes().to_vec()
    }
}

impl Shown {
    fn of(i: &InterceptItem) -> Self {
        Self {
            method: i.method.clone(),
            url: i.url.clone(),
            headers: i.headers.clone(),
            body: body_of(&i.body, i.body_base64),
        }
    }
}

/// Hides what sensitive rules wrote in `item`, shown of a message changed as `edits` say; what
/// is needed to undo it when it is forwarded. `None` when there was nothing to hide.
pub(crate) fn cover(item: &mut InterceptItem, edits: &FlowEdits) -> Option<Cover> {
    let request = item.phase == InterceptPhase::Request;
    let tainted = if request {
        &edits.tainted_request
    } else {
        &edits.tainted_response
    };
    let answer = !request && tainted.contains(FIELD_RESPONSE);
    if edits.secrets.is_empty() && edits.tainted_request.is_empty() && tainted.is_empty() {
        return None;
    }
    let real = Shown::of(item);
    let mut shown = real.clone();
    if request && tainted.contains("method") {
        MASK.clone_into(&mut shown.method);
    }
    if let Ok(url) = shown.url.parse::<Uri>() {
        let url = mask_url(url, &edits.tainted_request);
        shown.url = edits.secrets.hide_url(&url).unwrap_or(url).to_string();
    }
    for (name, value) in &mut shown.headers {
        if header_tainted(tainted, name) {
            MASK.clone_into(value);
        } else if request && name.eq_ignore_ascii_case("Host") && tainted.contains(FIELD_TARGET) {
            MASK_HOST.clone_into(value);
        } else {
            edits.secrets.hide_text(value);
        }
    }
    if tainted.contains("body") || answer {
        shown.body = MASK.as_bytes().to_vec();
    } else {
        edits.secrets.hide_in(&mut shown.body);
    }
    if shown.method == real.method
        && shown.url == real.url
        && shown.headers == real.headers
        && shown.body == real.body
    {
        return None;
    }
    item.method.clone_from(&shown.method);
    item.url.clone_from(&shown.url);
    item.headers.clone_from(&shown.headers);
    (item.body, item.body_base64) = body_text(&shown.body);
    let client = edits.client_version().filter(|_| request).map(|(r, body)| {
        let fields = r.head.lines().skip(1).filter_map(|l| l.split_once(':'));
        Shown {
            method: r.method.clone(),
            url: r.url.as_ref().map(Uri::to_string).unwrap_or_default(),
            headers: fields
                .map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
                .collect(),
            body: body.unwrap_or(&real.body).to_vec(),
        }
    });
    Some(Cover {
        shown,
        real,
        client,
    })
}

/// [`cover`] of a WebSocket message on a connection whose rules wrote `secrets`.
pub(crate) fn cover_message(item: &mut InterceptItem, secrets: &Secrets) -> Option<Cover> {
    let real = Shown::of(item);
    let mut shown = real.clone();
    if !secrets.hide_in(&mut shown.body) {
        return None;
    }
    (item.body, item.body_base64) = body_text(&shown.body);
    Some(Cover {
        shown,
        real,
        client: None,
    })
}

fn origin(url: &str) -> Option<(String, String)> {
    let u = Uri::from_str(url).ok()?;
    let scheme = u.scheme_str()?.to_ascii_lowercase();
    Some((scheme, uri_host_port(&u).to_ascii_lowercase()))
}

impl Cover {
    /// Puts what was hidden back into `edit` wherever its placeholder still stands. What the
    /// person typed in its place, or beside it, goes out as typed. An error, naming the field,
    /// when a placeholder stands where nobody can tell its value.
    pub(crate) fn uncover(&self, edit: &mut InterceptEdit) -> Result<(), String> {
        if edit.method.as_deref() == Some(self.shown.method.as_str()) {
            edit.method = Some(self.real.method.clone());
        }
        let mut moved = false;
        if let Some(given) = &mut edit.url {
            match self.real_url(given) {
                Some(url) => *given = url,
                None if given.contains(&MASK_PATH[1..]) => return Err("the URL".to_owned()),
                None => {}
            }
            moved = origin(given) != origin(&self.real.url);
        }
        let real = match &self.client {
            Some(client) if moved => {
                // Fields left alone hold what the rules wrote: they are replaced too.
                edit.headers
                    .get_or_insert_with(|| self.shown.headers.clone());
                if edit.body.is_none() && self.shown.body != self.real.body {
                    (edit.body, edit.body_base64) = {
                        let (text, base64) = body_text(&self.shown.body);
                        (Some(text), base64)
                    };
                }
                client
            }
            _ => &self.real,
        };
        if let Some(given) = edit.headers.take() {
            edit.headers = Some(self.real_headers(given, &real.headers, moved)?);
        }
        if let Some(text) = &edit.body {
            let given = body_of(text, edit.body_base64);
            let mask = MASK.as_bytes();
            let hid = self.shown.body != self.real.body;
            if hid && memchr::memmem::find(&given, mask).is_some() {
                let body = holes::put_back(&given, &self.shown.body, &real.body, mask);
                let body = body.ok_or("the body")?;
                (edit.body, edit.body_base64) = {
                    let (text, base64) = body_text(&body);
                    (Some(text), base64)
                };
            }
        }
        Ok(())
    }

    fn real_url(&self, given: &str) -> Option<String> {
        if given == self.shown.url {
            return Some(self.real.url.clone());
        }
        let shown: Uri = self.shown.url.parse().ok()?;
        let real: Uri = self.real.url.parse().ok()?;
        let url: Uri = given.parse().ok()?;
        let mut parts = url.clone().into_parts();
        if shown.host() == Some(MASK_HOST) && url.host() == Some(MASK_HOST) {
            parts.scheme = real.scheme().cloned();
            parts.authority = real.authority().cloned();
        }
        let path = |u: &Uri| {
            u.path_and_query()
                .map_or("/", PathAndQuery::as_str)
                .to_owned()
        };
        let token = &MASK_PATH[1..];
        let (given, shown, real) = (path(&url), path(&shown), path(&real));
        if given.contains(token) && shown.contains(token) {
            let back = [&given, &shown, &real].map(|s| s.as_bytes());
            let back = holes::put_back(back[0], back[1], back[2], token.as_bytes())?;
            parts.path_and_query = PathAndQuery::try_from(back).ok();
        }
        Uri::from_parts(parts).ok().map(|u| u.to_string())
    }

    /// `given` with the values of `real` where a placeholder stands. A field shown as one
    /// placeholder and not `moved` gets its own value back, line by line.
    fn real_headers(&self, given: Fields, real: &Fields, moved: bool) -> Result<Fields, String> {
        // Hidden lines no line is called like any more: one of them may have a new name.
        let mut renamed: Vec<usize> = (0..self.shown.headers.len())
            .filter(|&i| {
                let (name, shown) = &self.shown.headers[i];
                *shown != self.real.headers[i].1
                    && !given.iter().any(|(n, _)| n.eq_ignore_ascii_case(name))
            })
            .collect();
        let mut left: Vec<Option<usize>> = (0..self.shown.headers.len()).map(Some).collect();
        let mut out = Vec::with_capacity(given.len());
        let mut done: Vec<String> = Vec::new();
        for (name, value) in given {
            let covered = |i: usize| {
                let ((n, shown), (_, real)) = (&self.shown.headers[i], &self.real.headers[i]);
                n.eq_ignore_ascii_case(&name) && shown != real
            };
            if !(value.contains(MASK) || value == MASK_HOST) {
                out.push((name, value));
                continue;
            }
            let at = (0..left.len()).filter(|&i| left[i].is_some() && covered(i));
            let at: Vec<usize> = at.collect();
            let same = at.iter().find(|&&i| self.shown.headers[i].1 == value);
            let Some(&i) = same.or(at.first()) else {
                // Its lines were replaced by the client's, all at once.
                if done.contains(&name.to_ascii_lowercase()) {
                    continue;
                }
                let as_shown =
                    |(n, v): &(String, String)| n.eq_ignore_ascii_case(&name) && *v == value;
                if value == MASK_HOST || self.shown.headers.iter().any(as_shown) {
                    out.push((name, value));
                    continue;
                }
                let from = renamed.iter().copied();
                let mut from = from.filter(|&i| self.shown.headers[i].1 == value);
                let (Some(i), None) = (from.next(), from.next()) else {
                    return Err(format!("header {name}"));
                };
                renamed.retain(|&r| r != i);
                if !moved {
                    out.push((name, self.real.headers[i].1.clone()));
                    continue;
                }
                let old = &self.shown.headers[i].0;
                let own = real.iter().filter(|(n, _)| n.eq_ignore_ascii_case(old));
                out.extend(own.map(|(_, v)| (name.clone(), v.clone())));
                continue;
            };
            left[i] = None;
            let shown = &self.shown.headers[i].1;
            let put = |real: &str| {
                let put = holes::put_back(
                    value.as_bytes(),
                    shown.as_bytes(),
                    real.as_bytes(),
                    MASK.as_bytes(),
                );
                put.map(|v| String::from_utf8_lossy(&v).into_owned())
                    .or_else(|| holes::after_scheme(&value, real, MASK).filter(|_| shown == MASK))
            };
            // An edit that moves the request sets its `Host` too.
            if !moved || name.eq_ignore_ascii_case("Host") {
                let real = &self.real.headers[i].1;
                let v = put(real).ok_or_else(|| format!("header {name}"))?;
                out.push((name, v));
                continue;
            }
            // The client's lines of the field, none when it sent none.
            let own = real.iter().filter(|(n, _)| n.eq_ignore_ascii_case(&name));
            let own: Vec<String> = own.map(|(_, v)| v.clone()).collect();
            if own.len() == 1
                && let Some(v) = put(&own[0])
            {
                out.push((name.clone(), v));
            } else if value == *shown {
                out.extend(own.into_iter().map(|v| (name.clone(), v)));
            } else {
                return Err(format!("header {name}"));
            }
            done.push(name.to_ascii_lowercase());
            for (i, l) in left.iter_mut().enumerate() {
                if self.shown.headers[i].0.eq_ignore_ascii_case(&name) {
                    *l = None;
                }
            }
        }
        Ok(out)
    }
}

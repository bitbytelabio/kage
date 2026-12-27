//! One queued request and what came back for it.

use std::sync::{Arc, OnceLock};

use serde::Serialize;

use kage_wire::bytes::latin1_decode;
use kage_wire::http1::{skip_interim, status_code};

use crate::script::HideSecrets;

/// Response attributes computed once per response.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Stats {
    status: i64,
    word_count: i64,
    line_count: i64,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct ReqRecord {
    pub(crate) id: u64,
    pub(crate) words: Vec<String>,
    pub(crate) label: String,
    pub(crate) gate: Option<String>,
    /// Set once the gate released the request and it was answered, or from `send`'s `repeat_of`.
    pub(crate) release: Option<Release>,
    pub(crate) learn: u32,
    /// The template as passed to `queue`, before `$randomplz` and payload substitution.
    pub(crate) template: rhai::ImmutableString,
    /// As shown: without the secrets [`EditRequest`](crate::EditRequest) filled in.
    pub(crate) request: Arc<[u8]>,
    /// The bytes sent and those before the secrets were filled in, when there are any.
    pub(crate) filled: Option<Filled>,
    /// Write through [`ReqRecord::set_response`] so the cached stats follow.
    pub(crate) response: Option<Vec<u8>>,
    /// The response as received, when secrets were hidden in `response`.
    pub(crate) received: Option<Vec<u8>>,
    /// Filled lazily from `response`; visible only so `..ReqRecord::default()` works crate-wide.
    pub(crate) stats: OnceLock<Stats>,
    pub(crate) error: Option<String>,
    pub(crate) connection_id: String,
    /// Microseconds since engine start.
    pub(crate) sent_us: i64,
    /// Microseconds after `sent_us`; negative when the response beat the last byte.
    pub(crate) ttfb_us: i64,
    pub(crate) ttlb_us: i64,
    /// Microseconds since engine start.
    pub(crate) arrival_us: i64,
    pub(crate) interesting: bool,
    pub(crate) endpoint: String,
    /// The 3xx answers followed to reach this request, oldest first (`RunConfig::redirects`).
    pub(crate) hops: Vec<TableRow>,
}

/// The place of a request in a gated release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Release {
    /// Random, one per run.
    pub run_id: String,
    pub gate: String,
    /// How many requests the gate released together; 0: this one was sent alone, once all of
    /// them were answered.
    pub copies: u32,
}

#[cfg(feature = "proxy")]
impl From<Release> for kage_proxy::Release {
    fn from(r: Release) -> Self {
        Self {
            run_id: r.run_id,
            gate: r.gate,
            copies: r.copies,
        }
    }
}

/// A request before and after secrets were filled in.
#[derive(Debug, Clone)]
pub(crate) struct Filled {
    pub(crate) before: Arc<[u8]>,
    pub(crate) sent: Arc<[u8]>,
}

impl ReqRecord {
    /// The request as sent.
    pub(crate) fn sent(&self) -> &[u8] {
        self.filled.as_ref().map_or(&self.request, |f| &f.sent)
    }

    /// The response as received, to act on: it may hold secrets.
    pub(crate) fn received(&self) -> Option<&[u8]> {
        self.received.as_deref().or(self.response.as_deref())
    }

    /// Hides secrets in what came back.
    pub(crate) fn hide(&mut self, hide: &HideSecrets) {
        if let Some(e) = &mut self.error
            && let Some(h) = hide(e.as_bytes())
        {
            *e = String::from_utf8_lossy(&h).into_owned();
        }
        if let Some(r) = &self.response
            && let Some(h) = hide(r)
        {
            let received = self.response.take();
            self.set_response(Some(h));
            self.received = received;
        }
    }

    fn response(&self) -> &[u8] {
        self.response.as_deref().unwrap_or_default()
    }

    pub(crate) fn set_response(&mut self, response: Option<Vec<u8>>) {
        self.response = response;
        self.received = None;
        self.stats = OnceLock::new();
    }

    fn stats(&self) -> Stats {
        *self.stats.get_or_init(|| match &self.response {
            None => Stats::default(),
            Some(r) => Stats {
                status: status_code(&r[skip_interim(r)..]),
                // Kotlin `split(Regex("[^a-zA-Z0-9]")).size` on the Latin-1 response.
                word_count: r.iter().filter(|b| !b.is_ascii_alphanumeric()).count() as i64 + 1,
                line_count: r.iter().filter(|&&b| b == b'\n').count() as i64 + 1,
            },
        })
    }

    pub(crate) fn status(&self) -> i64 {
        self.stats().status
    }

    pub(crate) fn length(&self) -> i64 {
        self.response().len() as i64
    }

    pub(crate) fn word_count(&self) -> i64 {
        self.stats().word_count
    }

    pub(crate) fn line_count(&self) -> i64 {
        self.stats().line_count
    }

    pub(crate) fn row(&self) -> TableRow {
        TableRow {
            id: self.id,
            words: self.words.clone(),
            label: self.label.clone(),
            status: self.status(),
            word_count: self.word_count(),
            line_count: self.line_count(),
            length: self.length(),
            ttfb_us: self.ttfb_us,
            ttlb_us: self.ttlb_us,
            connection_id: self.connection_id.clone(),
            interesting: self.interesting,
            error: self.error.clone(),
            endpoint: self.endpoint.clone(),
            request: latin1_decode(&self.request),
            response: self.response.as_deref().map(latin1_decode),
            hops: self.hops.clone(),
            release: self.release.clone(),
        }
    }
}

/// A snapshot of a request a script added to the results table.
#[derive(Debug, Clone, Serialize)]
pub struct TableRow {
    pub id: u64,
    pub words: Vec<String>,
    pub label: String,
    pub status: i64,
    pub word_count: i64,
    pub line_count: i64,
    pub length: i64,
    pub ttfb_us: i64,
    pub ttlb_us: i64,
    pub connection_id: String,
    pub interesting: bool,
    pub error: Option<String>,
    /// `scheme://host:port` of the engine that sent the request.
    pub endpoint: String,
    /// The request as sent (without filled-in secrets), Latin-1 decoded.
    pub request: String,
    /// The response head plus decoded body, Latin-1 decoded; `None` when the request failed.
    pub response: Option<String>,
    /// The redirects followed to reach this response, oldest first; empty unless
    /// [`crate::RunConfig::redirects`] is set.
    pub hops: Vec<TableRow>,
    /// `None` for a request that no gate held.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release: Option<Release>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes() {
        let rec = ReqRecord {
            response: Some(b"HTTP/1.1 404 Not Found\r\n\r\na-b".to_vec()),
            ..ReqRecord::default()
        };
        assert_eq!(rec.status(), 404);
        assert_eq!(rec.length(), 29);
        // Separators: 3 spaces, '/', '.', 4 CR/LF bytes, '-'.
        assert_eq!(rec.word_count(), 11);
        assert_eq!(rec.line_count(), 3);
        assert_eq!(ReqRecord::default().status(), 0);
        assert_eq!(ReqRecord::default().word_count(), 0);
    }
}

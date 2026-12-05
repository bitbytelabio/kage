//! One queued request and what came back for it.

use serde::Serialize;

use crate::bytes::latin1_decode;
use crate::http1::{skip_interim, status_code};

#[derive(Debug, Default, Clone)]
pub(crate) struct ReqRecord {
    pub(crate) id: u64,
    pub(crate) words: Vec<String>,
    pub(crate) label: String,
    pub(crate) gate: Option<String>,
    pub(crate) learn: u32,
    pub(crate) request: Vec<u8>,
    pub(crate) response: Option<Vec<u8>>,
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
}

impl ReqRecord {
    fn response(&self) -> &[u8] {
        self.response.as_deref().unwrap_or_default()
    }

    pub(crate) fn status(&self) -> i64 {
        self.response
            .as_deref()
            .map_or(0, |r| status_code(&r[skip_interim(r)..]))
    }

    pub(crate) fn length(&self) -> i64 {
        self.response().len() as i64
    }

    /// Kotlin `split(Regex("[^a-zA-Z0-9]")).size` on the Latin-1 response.
    pub(crate) fn word_count(&self) -> i64 {
        match &self.response {
            None => 0,
            Some(r) => r.iter().filter(|b| !b.is_ascii_alphanumeric()).count() as i64 + 1,
        }
    }

    pub(crate) fn line_count(&self) -> i64 {
        match &self.response {
            None => 0,
            Some(r) => r.iter().filter(|&&b| b == b'\n').count() as i64 + 1,
        }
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
    /// The request as sent, Latin-1 decoded.
    pub request: String,
    /// The response head plus decoded body, Latin-1 decoded; `None` when the request failed.
    pub response: Option<String>,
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

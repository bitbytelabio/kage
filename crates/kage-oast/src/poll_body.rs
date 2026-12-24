//! Reads the answer of `/poll` while it arrives.
//!
//! The server forgets an entry when it hands it out, and it logs what strangers send in full: one
//! oversized request must cost its own entry, never the poll.

use crate::Error;

/// Largest single entry kept, as text in the answer.
const MAX_DATA_ENTRY: usize = 64 << 20;
const MAX_SHARED_ENTRY: usize = 4 << 20;
/// Most text kept per poll. The buckets every client gets are limited apart from the session's own.
const MAX_DATA: usize = 256 << 20;
const MAX_SHARED: usize = 64 << 20;

/// The entries of one answer. `data` is encrypted, `extra` and `tld_data` are JSON.
#[derive(Default)]
pub(crate) struct PollResponse {
    pub(crate) data: Vec<String>,
    pub(crate) extra: Vec<String>,
    pub(crate) tld_data: Vec<String>,
    pub(crate) aes_key: Option<String>,
    /// Entries that were too large or not a string.
    pub(crate) skipped: usize,
}

#[derive(Clone, Copy, PartialEq)]
enum Field {
    Data,
    Extra,
    TldData,
    AesKey,
    Other,
}

/// A JSON object of strings and arrays of strings, fed in pieces.
#[derive(Default)]
pub(crate) struct PollBody {
    out: PollResponse,
    /// Of `{` and `[`.
    depth: usize,
    started: bool,
    field: Option<Field>,
    /// After the colon of a key of the outer object.
    in_value: bool,
    in_string: bool,
    escaped: bool,
    /// The string being read, with its quotes; empty once it is too long.
    text: Vec<u8>,
    too_long: bool,
    kept_data: usize,
    kept_shared: usize,
    data_ended: bool,
}

impl PollBody {
    pub(crate) fn feed(&mut self, mut chunk: &[u8]) -> Result<(), Error> {
        while !chunk.is_empty() {
            if self.in_string {
                let end = chunk
                    .iter()
                    .position(|b| matches!(b, b'"' | b'\\'))
                    .unwrap_or(chunk.len());
                if self.escaped {
                    self.push(&chunk[..1]);
                    self.escaped = false;
                    chunk = &chunk[1..];
                    continue;
                }
                self.push(&chunk[..end]);
                chunk = &chunk[end..];
                if let Some((&b, rest)) = chunk.split_first() {
                    self.push(&[b]);
                    chunk = rest;
                    if b == b'\\' {
                        self.escaped = true;
                    } else {
                        self.in_string = false;
                        self.end_of_string();
                    }
                }
                continue;
            }
            let b = chunk[0];
            chunk = &chunk[1..];
            if !self.started && !b.is_ascii_whitespace() {
                if b != b'{' {
                    return Err(Error::Decode("poll body is not a JSON object".into()));
                }
                self.started = true;
            }
            match b {
                b'"' => {
                    self.in_string = true;
                    self.text.clear();
                    self.too_long = false;
                    self.push(b"\"");
                }
                b'{' | b'[' => self.depth += 1,
                b'}' | b']' => self.depth = self.depth.saturating_sub(1),
                b':' if self.depth == 1 => self.in_value = true,
                b',' if self.depth == 1 => {
                    self.data_ended |= self.field == Some(Field::Data);
                    self.in_value = false;
                    self.field = None;
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Whether the session has entries of its own, as soon as the answer tells.
    pub(crate) fn has_data(&self) -> Option<bool> {
        let found = !self.out.data.is_empty();
        (found || self.data_ended).then_some(found)
    }

    /// An empty answer has no entries; one that breaks off is an error.
    pub(crate) fn finish(self) -> Result<PollResponse, Error> {
        if self.depth != 0 || self.in_string {
            return Err(Error::Decode("poll body ends early".into()));
        }
        Ok(self.out)
    }

    /// What arrived before the connection broke, when it holds all of the session's own entries.
    /// The key to read them comes after them.
    pub(crate) fn cut_off(mut self) -> Option<PollResponse> {
        self.out.aes_key.as_ref()?;
        self.out.skipped += 1;
        Some(self.out)
    }

    fn push(&mut self, bytes: &[u8]) {
        if self.too_long {
            return;
        }
        let max = match self.field {
            Some(Field::Data) => MAX_DATA_ENTRY,
            _ => MAX_SHARED_ENTRY,
        };
        if self.text.len() + bytes.len() > max {
            self.too_long = true;
            self.text = Vec::new();
        } else {
            self.text.extend_from_slice(bytes);
        }
    }

    fn end_of_string(&mut self) {
        if self.depth == 1 && !self.in_value {
            self.field = Some(match self.text.as_slice() {
                b"\"data\"" => Field::Data,
                b"\"extra\"" => Field::Extra,
                b"\"tlddata\"" | b"\"tld_data\"" => Field::TldData,
                b"\"aes_key\"" => Field::AesKey,
                _ => Field::Other,
            });
            return;
        }
        let field = match (self.depth, self.field) {
            (1, Some(Field::AesKey)) => Field::AesKey,
            (2, Some(f @ (Field::Data | Field::Extra | Field::TldData))) => f,
            _ => return,
        };
        let (kept, max) = if field == Field::Data {
            (&mut self.kept_data, MAX_DATA)
        } else {
            (&mut self.kept_shared, MAX_SHARED)
        };
        let text = (!self.too_long && *kept + self.text.len() <= max)
            .then(|| serde_json::from_slice::<String>(&self.text).ok())
            .flatten();
        let Some(text) = text else {
            self.out.skipped += 1;
            return;
        };
        *kept += self.text.len();
        match field {
            Field::Data => self.out.data.push(text),
            Field::Extra => self.out.extra.push(text),
            Field::TldData => self.out.tld_data.push(text),
            Field::AesKey => self.out.aes_key = Some(text),
            Field::Other => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(body: &str, piece: usize) -> Result<PollResponse, Error> {
        let mut p = PollBody::default();
        for chunk in body.as_bytes().chunks(piece) {
            p.feed(chunk)?;
        }
        p.finish()
    }

    #[test]
    fn entries_survive_any_split_of_the_body() {
        let body = r#" {"data":["a\"b","c\\"],"other":{"data":["no"],"x":[1,["no"]]},"extra":null,
            "aes_key":"k\u00e9","tlddata":["{\"full-id\":\"é [}],:\"}", 5, "z"]} "#;
        for piece in [1, 2, 3, 7, 4096] {
            let r = read(body, piece).unwrap();
            assert_eq!(r.data, ["a\"b", "c\\"], "pieces of {piece}");
            assert!(r.extra.is_empty());
            assert_eq!(r.aes_key.as_deref(), Some("ké"));
            assert_eq!(r.tld_data, ["{\"full-id\":\"é [}],:\"}", "z"]);
            assert_eq!(r.skipped, 0);
        }
    }

    #[test]
    fn an_oversized_entry_costs_only_itself() {
        let huge = "x".repeat(MAX_SHARED_ENTRY + 1);
        let body = format!(r#"{{"tlddata":["a","{huge}","b"],"data":["own"],"aes_key":"k"}}"#);
        let r = read(&body, 16 << 10).unwrap();
        assert_eq!(r.tld_data, ["a", "b"]);
        assert_eq!(r.data, ["own"]);
        assert_eq!(r.skipped, 1);
    }

    #[test]
    fn a_broken_connection_keeps_the_entries_that_can_be_read() {
        let mut p = PollBody::default();
        p.feed(br#"{"data":["own"],"extra":["a"#).unwrap();
        assert!(p.cut_off().is_none(), "no key yet");
        let mut p = PollBody::default();
        p.feed(br#"{"data":["own"],"aes_key":"k","tlddata":["a","b"#)
            .unwrap();
        let r = p.cut_off().unwrap();
        assert_eq!((r.data.len(), r.tld_data.len(), r.skipped), (1, 1, 1));
    }

    #[test]
    fn own_entries_are_known_before_the_shared_ones() {
        for (start, known) in [
            (r#"{"data":["#, None),
            (r#"{"data":["own""#, Some(true)),
            (r#"{"data":[],"extra":["#, Some(false)),
            (r#"{"data":null,"#, Some(false)),
        ] {
            let mut p = PollBody::default();
            p.feed(start.as_bytes()).unwrap();
            assert_eq!(p.has_data(), known, "{start}");
        }
    }

    #[test]
    fn empty_and_broken_answers() {
        assert!(read("", 1).unwrap().data.is_empty());
        assert!(read(r#"{"data":[]}"#, 1).unwrap().aes_key.is_none());
        assert!(read(r#"{"data":["a""#, 1).is_err());
        assert!(read("<html>", 1).is_err());
    }
}

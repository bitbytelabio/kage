//! `kage://` handles: stable names of everything `kaged` stores.
//!
//! ```text
//! kage://ex/<id>[/req|/resp][/body][?range=A:B]   exchange, side, body bytes
//! kage://ex/<id>?version=original|edited          … in another version than the one on the wire
//! kage://ic/<n>          held intercept item     kage://job/<n>[/row/<k>]  job, row
//! kage://oast/<probe>    OAST probe + hits       kage://mail/<box>[/<msg>] mailbox, message
//! kage://acct/<name>[/totp|/passkey/<n>|/secret/<label>]                    vault objects
//! kage://iss/<n>         issue                   kage://profile/<name>     browser profile
//! kage://s/<session>     session                 kage://out/<n>            spilled exec output
//! kage://@<project>/<kind>/…                     the same object in a linked project
//! ```

use std::fmt;
use std::str::FromStr;

use crate::text::parse_range;

/// The object kind of a handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Exchange,
    Intercept,
    Job,
    Oast,
    Mail,
    Account,
    Issue,
    Profile,
    Session,
    Output,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Exchange => "ex",
            Kind::Intercept => "ic",
            Kind::Job => "job",
            Kind::Oast => "oast",
            Kind::Mail => "mail",
            Kind::Account => "acct",
            Kind::Issue => "iss",
            Kind::Profile => "profile",
            Kind::Session => "s",
            Kind::Output => "out",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "ex" => Kind::Exchange,
            "ic" => Kind::Intercept,
            "job" => Kind::Job,
            "oast" => Kind::Oast,
            "mail" => Kind::Mail,
            "acct" => Kind::Account,
            "iss" => Kind::Issue,
            "profile" => Kind::Profile,
            "s" => Kind::Session,
            "out" => Kind::Output,
            _ => return None,
        })
    }

    fn label(self) -> &'static str {
        match self {
            Kind::Exchange => "an exchange",
            Kind::Intercept => "a held intercept item",
            Kind::Job => "a job",
            Kind::Oast => "an OAST probe",
            Kind::Mail => "a mailbox",
            Kind::Account => "an account",
            Kind::Issue => "an issue",
            Kind::Profile => "a browser profile",
            Kind::Session => "a session",
            Kind::Output => "spilled exec output",
        }
    }

    /// The command that shows the object `id` of `project`, the current one when `None`.
    fn hint(self, project: Option<&str>, id: &str) -> String {
        let kage = project.map_or_else(|| "kage".to_owned(), |p| format!("kage --project {p}"));
        match self {
            Kind::Exchange => format!("{kage} show {id}"),
            Kind::Intercept => format!("{kage} icpt show {id}"),
            Kind::Job => format!("{kage} job show {id}"),
            Kind::Oast => format!("{kage} oast ls"),
            Kind::Mail => format!("{kage} mail ls"),
            Kind::Account => format!("{kage} account show {id}"),
            Kind::Issue => format!("{kage} issue show {id}"),
            Kind::Profile => format!("{kage} browser ls"),
            Kind::Session => format!("{kage} session ls"),
            Kind::Output => format!("{kage} show kage://out/{id}"),
        }
    }
}

/// A parsed `kage://` handle.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Handle {
    /// Linked project name (`@proj`); `None` is the current project.
    pub project: Option<String>,
    pub kind: Kind,
    pub id: String,
    /// Path segments after the id (`resp`, `body`, `row/3`, `passkey/2`…).
    pub sub: Vec<String>,
    /// `?range=A:B` as `(offset, len)`; `len == 0` runs to the end.
    pub range: Option<(u64, u64)>,
    /// `?version=…` of an exchange, as given.
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HandleError {
    #[error("not a kage:// handle: {0}")]
    NotHandle(String),
    #[error("unknown handle kind {kind:?} in {raw}")]
    UnknownKind { kind: String, raw: String },
    #[error("{raw} is {} (hint: {})", .got.label(), .got.hint(.project.as_deref(), .id))]
    WrongKind {
        raw: String,
        got: Kind,
        want: Kind,
        project: Option<String>,
        id: String,
    },
    #[error("handle {0} has no id")]
    NoId(String),
    #[error("bad range in {0} (want ?range=A:B)")]
    BadRange(String),
}

impl Handle {
    pub fn new(kind: Kind, id: impl Into<String>) -> Self {
        Self {
            project: None,
            kind,
            id: id.into(),
            sub: Vec::new(),
            range: None,
            version: None,
        }
    }

    /// `kage://ex/<id>`.
    pub fn exchange(id: &str) -> String {
        Self::new(Kind::Exchange, id).to_string()
    }

    /// Resolves `raw` as a handle of `kind`, or as a bare id of that kind.
    pub fn id_of(raw: &str, kind: Kind) -> Result<Handle, HandleError> {
        let raw = raw.trim();
        if raw.starts_with("kage://") {
            let h: Handle = raw.parse()?;
            if h.kind != kind {
                return Err(HandleError::WrongKind {
                    raw: raw.to_owned(),
                    got: h.kind,
                    want: kind,
                    project: h.project,
                    id: h.id,
                });
            }
            return Ok(h);
        }
        if raw.is_empty() {
            return Err(HandleError::NoId(raw.to_owned()));
        }
        Ok(Handle::new(kind, raw))
    }
}

impl FromStr for Handle {
    type Err = HandleError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let rest = raw
            .trim()
            .strip_prefix("kage://")
            .ok_or_else(|| HandleError::NotHandle(raw.to_owned()))?;
        let (path, query) = match rest.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (rest, None),
        };
        let mut segs = path.split('/').filter(|s| !s.is_empty());
        let mut first = segs
            .next()
            .ok_or_else(|| HandleError::NoId(raw.to_owned()))?;
        let project = match first.strip_prefix('@') {
            Some(p) => {
                let p = p.to_owned();
                first = segs
                    .next()
                    .ok_or_else(|| HandleError::NoId(raw.to_owned()))?;
                Some(p)
            }
            None => None,
        };
        let kind = Kind::parse(first).ok_or_else(|| HandleError::UnknownKind {
            kind: first.to_owned(),
            raw: raw.to_owned(),
        })?;
        let id = segs
            .next()
            .ok_or_else(|| HandleError::NoId(raw.to_owned()))?
            .to_owned();
        let sub = segs.map(str::to_owned).collect();
        let mut range = None;
        let mut version = None;
        if let Some(q) = query {
            for kv in q.split('&') {
                if let Some(v) = kv.strip_prefix("range=") {
                    range =
                        Some(parse_range(v).ok_or_else(|| HandleError::BadRange(raw.to_owned()))?);
                } else if let Some(v) = kv.strip_prefix("version=") {
                    version = Some(v.to_owned());
                }
            }
        }
        Ok(Handle {
            project,
            kind,
            id,
            sub,
            range,
            version,
        })
    }
}

impl fmt::Display for Handle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("kage://")?;
        if let Some(p) = &self.project {
            write!(f, "@{p}/")?;
        }
        write!(f, "{}/{}", self.kind.as_str(), self.id)?;
        for s in &self.sub {
            write!(f, "/{s}")?;
        }
        let mut sep = '?';
        if let Some((a, n)) = self.range {
            if n == 0 {
                write!(f, "{sep}range={a}:")?;
            } else {
                write!(f, "{sep}range={a}:{}", a + n)?;
            }
            sep = '&';
        }
        if let Some(v) = &self.version {
            write!(f, "{sep}version={v}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips() {
        for raw in [
            "kage://ex/1765337000-0000002a",
            "kage://ex/1765337000-0000002a/resp/body?range=2048:4096",
            "kage://@projB/iss/9",
            "kage://acct/alice/passkey/2",
            "kage://job/7/row/3",
            "kage://s/3f9a",
            "kage://ex/1-2/req?range=0:9&version=original",
        ] {
            let h: Handle = raw.parse().unwrap();
            assert_eq!(h.to_string(), raw);
        }
    }

    #[test]
    fn parses_parts() {
        let h: Handle = "kage://@b/ex/1-2/resp?range=10:".parse().unwrap();
        assert_eq!(h.project.as_deref(), Some("b"));
        assert_eq!(h.kind, Kind::Exchange);
        assert_eq!(h.id, "1-2");
        assert_eq!(h.sub, ["resp"]);
        assert_eq!(h.range, Some((10, 0)));
    }

    #[test]
    fn bare_ids_and_errors() {
        assert_eq!(Handle::id_of("1-2", Kind::Exchange).unwrap().id, "1-2");
        assert_eq!(
            Handle::id_of("kage://iss/1", Kind::Exchange)
                .unwrap_err()
                .to_string(),
            "kage://iss/1 is an issue (hint: kage issue show 1)"
        );
        assert_eq!(
            Handle::id_of("kage://job/7", Kind::Exchange)
                .unwrap_err()
                .to_string(),
            "kage://job/7 is a job (hint: kage job show 7)"
        );
        assert_eq!(
            Handle::id_of("kage://@projB/iss/9", Kind::Exchange)
                .unwrap_err()
                .to_string(),
            "kage://@projB/iss/9 is an issue (hint: kage --project projB issue show 9)"
        );
        assert!(
            "kage://nope/1"
                .parse::<Handle>()
                .unwrap_err()
                .to_string()
                .contains("unknown handle kind \"nope\"")
        );
        assert!("kage://ex".parse::<Handle>().is_err());
    }
}

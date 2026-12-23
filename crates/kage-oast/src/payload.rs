//! Probe hosts, their listener-specific forms, dynamic HTTP answers and hosted files.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{Error, Session};

/// A payload host. `nonce` is the key hits come back with (see [`crate::Interaction::nonce`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Probe {
    pub nonce: String,
    pub domain: String,
}

impl Probe {
    /// The first label of `domain`: the whole id (`<cid><nonce>`), or the short name.
    pub fn id(&self) -> &str {
        self.domain.split('.').next().unwrap_or_default()
    }

    /// The probe in the form each listener can attribute.
    pub fn payloads(&self) -> Payloads {
        let host = &self.domain;
        let id = self.id();
        Payloads {
            http: format!("http://{host}/"),
            https: format!("https://{host}/"),
            mail: format!("probe@{host}"),
            ldap: format!("ldap://{host}/{id}"),
            ftp: format!("ftp://{id}:x@{host}/"),
            smb: format!("\\\\{host}\\share"),
        }
    }
}

/// The probe in the form each listener can attribute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Payloads {
    /// `http://<host>/`
    pub http: String,
    /// `https://<host>/`
    pub https: String,
    /// `probe@<host>`
    pub mail: String,
    /// `ldap://<host>/<id>`
    pub ldap: String,
    /// `ftp://<id>:x@<host>/`
    pub ftp: String,
    /// `\\<host>\share`
    pub smb: String,
}

/// The HTTP answer a payload URL asks the server for (`-dynamic-resp`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answer {
    /// Status 100..=999; the server crashes the request on others.
    pub status: Option<u16>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub delay_secs: u32,
    /// `""` means `/`. A path the server answers itself is an error that says so.
    pub path: String,
}

impl Answer {
    /// The URL of this answer on `probe`.
    pub fn url(&self, scheme: &str, probe: &Probe) -> Result<String, Error> {
        let path = if self.path.is_empty() {
            "/"
        } else {
            self.path.as_str()
        };
        if !path.starts_with('/') {
            return Err(Error::Decode(format!(
                "answer path {path:?} must start with /"
            )));
        }
        if path.contains('?') || path.contains('#') {
            return Err(Error::Decode(format!(
                "answer path {path:?} must not contain a query or fragment"
            )));
        }
        if let Some(reason) = reserved_path(path) {
            return Err(Error::Decode(format!(
                "the server answers {path} itself ({reason}); choose another answer path"
            )));
        }
        if let Some(status) = self.status
            && !(100..=999).contains(&status)
        {
            return Err(Error::Decode(format!(
                "answer status {status} must be between 100 and 999"
            )));
        }
        // Encode the path with the URL parser on a placeholder host: a probe host below an
        // IP address (`<id>.127.0.0.1`) is not a valid URL host for the parser.
        let mut path_url = Url::parse("http://example.invalid/")
            .map_err(|e| Error::Decode(format!("answer url: {e}")))?;
        path_url.set_path(path);
        let encoded_path = path_url.path();
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        if let Some(status) = self.status {
            query.append_pair("status", &status.to_string());
        }
        for (name, value) in &self.headers {
            query.append_pair("header", &format!("{name}:{value}"));
        }
        if !self.body.is_empty() {
            query.append_pair("b64_body", &STANDARD.encode(&self.body));
        }
        if self.delay_secs > 0 {
            query.append_pair("delay", &self.delay_secs.to_string());
        }
        let query = query.finish();
        let mut url = format!("{scheme}://{}{encoded_path}", probe.domain);
        if !query.is_empty() {
            url.push('?');
            url.push_str(&query);
        }
        Ok(url)
    }
}

/// Paths the server handles before `-dynamic-resp`, so a payload URL cannot choose their answer.
fn reserved_path(path: &str) -> Option<&'static str> {
    let lower = path.to_ascii_lowercase();
    if lower == "/robots.txt" {
        return Some("robots.txt");
    }
    if lower.ends_with(".json") || lower.ends_with(".xml") {
        return Some("reflection path");
    }
    if lower.starts_with("/s/") || lower.starts_with("/f/") {
        return Some("static or hosted file path");
    }
    if matches!(
        lower.as_str(),
        "/register" | "/deregister" | "/poll" | "/upload" | "/metrics"
    ) {
        return Some("API endpoint");
    }
    None
}

/// A file to host on the server.
#[derive(Debug, Clone)]
pub struct UploadFile<'a> {
    pub name: &'a str,
    pub data: &'a [u8],
}

/// A file hosted by the server.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct HostedFile {
    pub name: String,
    pub size: u64,
    pub sha256: String,
    pub http_path: String,
    pub ftp_path: Option<String>,
}

impl HostedFile {
    /// `http(s)://<payload host><http_path>`.
    pub fn url(&self, scheme: &str, probe: &Probe) -> String {
        format!("{scheme}://{}{}", probe.domain, self.http_path)
    }

    /// `ftp://<id>:x@<host><ftp_path>`, when the server exposes an FTP path.
    pub fn ftp_url(&self, probe: &Probe) -> Option<String> {
        self.ftp_path
            .as_deref()
            .filter(|p| !p.is_empty())
            .map(|p| format!("ftp://{}:x@{}{}", probe.id(), probe.domain, p))
    }
}

impl Session {
    /// A fresh probe; every call returns a different nonce.
    pub fn next_probe(&self) -> Result<Probe, Error> {
        let domain = self
            .domains()
            .first()
            .ok_or_else(|| Error::Decode("session has no domains".into()))?;
        self.next_probe_on(domain)
    }

    /// A fresh probe on `domain`; the error names the configured domains.
    pub fn next_probe_on(&self, domain: &str) -> Result<Probe, Error> {
        let domain = self.configured_domain(domain)?;
        let nonce = crate::id::nonce(self.lengths().nonce)?;
        let label = format!("{}{}", self.correlation_id(), nonce);
        Ok(Probe {
            nonce,
            domain: format!("{label}.{domain}"),
        })
    }

    /// A payload without an id for inputs that only take a few characters: 4 random z-base-32
    /// characters as `nonce`, on `domain`, else on the shortest domain. Only a server with
    /// `-wildcard` reports hits on it.
    pub fn short_probe(&self, domain: Option<&str>) -> Result<Probe, Error> {
        let domain = match domain {
            Some(domain) => self.configured_domain(domain)?.to_owned(),
            None => self
                .domains()
                .iter()
                .min_by_key(|d| d.len())
                .cloned()
                .ok_or_else(|| Error::Decode("session has no domains".into()))?,
        };
        let nonce = crate::id::short_nonce()?;
        Ok(Probe {
            domain: format!("{nonce}.{domain}"),
            nonce,
        })
    }

    fn configured_domain(&self, domain: &str) -> Result<String, Error> {
        let wanted = normalize_domain(domain);
        self.domains()
            .iter()
            .find(|d| **d == wanted)
            .cloned()
            .ok_or_else(|| {
                Error::Decode(format!(
                    "{domain:?} is not a configured domain (domains: {})",
                    self.domains().join(", ")
                ))
            })
    }
}

pub(crate) fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub(crate) fn normalize_domains(host: &str, extra: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in std::iter::once(host).chain(extra.iter().map(String::as_str)) {
        let domain = normalize_domain(raw);
        if !domain.is_empty() && !out.contains(&domain) {
            out.push(domain);
        }
    }
    out
}

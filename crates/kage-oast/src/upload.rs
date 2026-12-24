//! Hosting files on the Interactsh server (`/upload`, v1.4 or later).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};

use crate::payload::UploadFile;
use crate::{Error, HostedFile, Probe, Session};

/// The way on when uploads are off or the server predates file hosting.
const UPLOAD_UNSUPPORTED: &str =
    "this server does not host files: start it with -upload (v1.4 or later)";

#[derive(Serialize)]
struct UploadBody<'a> {
    #[serde(rename = "correlation-id")]
    correlation_id: &'a str,
    #[serde(rename = "secret-key")]
    secret_key: &'a str,
    files: Vec<UploadFileBody>,
}

#[derive(Serialize)]
struct UploadFileBody {
    name: String,
    data: String,
}

#[derive(Deserialize)]
struct UploadError {
    error: String,
}

#[derive(Deserialize)]
struct UploadResponse {
    #[serde(default)]
    files: Vec<HostedFile>,
}

impl Session {
    /// Hosts one file for `probe` as `<nonce>-<name>`. The files of a session share one
    /// directory, on every payload host, and the server replaces a file without a word: under its
    /// own name, a file of another probe would be served to whoever fetches this one.
    pub async fn host_file(
        &self,
        probe: &Probe,
        file: &UploadFile<'_>,
    ) -> Result<HostedFile, Error> {
        let name = format!("{}-{}", probe.nonce, file.name);
        let files = [UploadFile {
            name: &name,
            data: file.data,
        }];
        let hosted = self.upload(&files).await?;
        hosted
            .into_iter()
            .next()
            .ok_or_else(|| Error::Upload("the server's answer names no hosted file".into()))
    }

    /// Hosts files for the target to fetch, replacing the session's files of the same names. On
    /// 404 registers again and tries once more.
    pub async fn upload(&self, files: &[UploadFile<'_>]) -> Result<Vec<HostedFile>, Error> {
        validate_upload(files)?;
        if let Some(caps) = self.capabilities() {
            if !caps.upload {
                return Err(Error::Upload(UPLOAD_UNSUPPORTED.into()));
            }
            if caps.upload_max_files > 0 && files.len() > caps.upload_max_files as usize {
                return Err(Error::Upload(format!(
                    "{} files requested, this server accepts at most {} files per session: upload fewer files",
                    files.len(),
                    caps.upload_max_files
                )));
            }
            for file in files {
                if caps.upload_max_file_size > 0
                    && file.data.len() as u64 > caps.upload_max_file_size
                {
                    return Err(Error::Upload(format!(
                        "file {:?} is {} bytes, this server accepts at most {} bytes per file: use a smaller file",
                        file.name,
                        file.data.len(),
                        caps.upload_max_file_size
                    )));
                }
            }
        }
        let body = UploadBody {
            correlation_id: self.correlation_id(),
            secret_key: self.secret_key(),
            files: files
                .iter()
                .map(|f| UploadFileBody {
                    name: f.name.to_owned(),
                    data: STANDARD.encode(f.data),
                })
                .collect(),
        };
        match self.post_upload(&body).await? {
            Some(files) => Ok(files),
            None => {
                // 404: the server lost the registration (restart or expiry). Register the same
                // ids again and retry once.
                match self.register_again().await {
                    Ok(()) | Err(Error::AlreadyRegistered) => {}
                    Err(e) => return Err(e),
                }
                match self.post_upload(&body).await? {
                    Some(files) => Ok(files),
                    None => Err(Error::Upload(
                        "the server does not know this session (404): the registration was lost; register a new session".into(),
                    )),
                }
            }
        }
    }

    /// `Ok(None)` on 404 (unknown correlation id), so the caller can register again.
    async fn post_upload(&self, body: &UploadBody<'_>) -> Result<Option<Vec<HostedFile>>, Error> {
        let req = self
            .client()
            .post(self.endpoint().url("/upload"))
            .json(body);
        let (status, body) = self.request_raw(req).await?;
        if status == StatusCode::UNAUTHORIZED {
            return Err(Error::Unauthorized);
        }
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            let text = String::from_utf8_lossy(&body).trim().to_string();
            let reason = if text.is_empty() {
                status.to_string()
            } else {
                format!("{status}: {text}")
            };
            if status == StatusCode::NOT_IMPLEMENTED {
                return Err(Error::Upload(UPLOAD_UNSUPPORTED.into()));
            }
            // The same status is for a file that is too big.
            if status == StatusCode::PAYLOAD_TOO_LARGE && text.contains("already holds") {
                let error = serde_json::from_str::<UploadError>(&text);
                return Err(Error::SessionFull(error.map_or(text, |e| e.error)));
            }
            return Err(Error::Upload(format!(
                "the server refused the upload ({reason}): check the server's -upload limits and session"
            )));
        }
        match serde_json::from_slice::<UploadResponse>(&body) {
            Ok(resp) => Ok(Some(resp.files)),
            Err(e) => {
                let text = String::from_utf8_lossy(&body);
                if text.trim_start().starts_with('<') {
                    Err(Error::Upload(format!(
                        "{UPLOAD_UNSUPPORTED} (the server answered 200 with HTML: it predates v1.4)"
                    )))
                } else {
                    Err(Error::Upload(format!(
                        "unreadable upload response: {e}; check the server version"
                    )))
                }
            }
        }
    }
}

fn validate_upload(files: &[UploadFile<'_>]) -> Result<(), Error> {
    if files.is_empty() {
        return Err(Error::Upload("no files to upload".into()));
    }
    let mut seen = Vec::with_capacity(files.len());
    for file in files {
        if !valid_name(file.name) {
            return Err(Error::Upload(format!(
                "file name {:?} is not allowed: use 1-128 letters, digits, dot, dash or underscore, starting with a letter or digit",
                file.name
            )));
        }
        if file.data.is_empty() {
            return Err(Error::Upload(format!(
                "file {:?} is empty: a hosted file needs content",
                file.name
            )));
        }
        if seen.contains(&file.name) {
            return Err(Error::Upload(format!(
                "duplicate file name {:?}: give each file a different name",
                file.name
            )));
        }
        seen.push(file.name);
    }
    Ok(())
}

fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

//! Recording path: the write lock, exchange inserts and body spilling into the blob store.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};

use crate::natural_key::template_path;
use kage_mitm::{Flow, uri_hostname};
use kage_rewrite::{self as rewrite, TraceLine};
use rusqlite::params;
use sha2::{Digest, Sha256};
use tracing::error;

use super::perms::{create_dir_0700, enforce_mode_0600, enforce_mode_0700};
use super::schema::{BLOB_PREVIEW, MAX_INDEX_BODY, MAX_INLINE_BODY};
use super::views::{
    RequestView, ResponseView, binary_tag, clip_bytes, flow_request_view, flow_response_view,
    header_lines, is_binary_body, opt_nonempty, request_head, truncate_utf8,
};
use super::{Traffic, unix_now};
use crate::encoding::index_body;
use crate::error::{RecordError, RecordStep, Result};
use crate::rewrite::flow::{applied_rules, write_trace};
use crate::store::fts_queue::FtsJob;
use crate::store::sqlite_pool::TextBytes;

#[derive(Debug, Clone, Default)]
pub(crate) struct StoredBody {
    pub inline: Option<Vec<u8>>,
    pub hash: String,
    pub index: String,
}

/// Send-safe write lock (`Send` guard so `HostDeleteStage` can be held across `.await` points
/// while preserving sync locking across SQLite write sites).
#[derive(Clone, Default)]
pub(crate) struct WriteLock {
    inner: Arc<(Mutex<bool>, Condvar)>,
}

pub(crate) struct WriteLockGuard {
    inner: Arc<(Mutex<bool>, Condvar)>,
}

pub(crate) struct WriteLockErr(WriteLockGuard);

impl WriteLockErr {
    pub(crate) fn into_inner(self) -> WriteLockGuard {
        self.0
    }
}

impl WriteLock {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn lock(&self) -> Result<WriteLockGuard, WriteLockErr> {
        let (mu, cv) = &*self.inner;
        let mut locked = mu.lock().unwrap_or_else(|e| e.into_inner());
        while *locked {
            locked = cv.wait(locked).unwrap_or_else(|e| e.into_inner());
        }
        *locked = true;
        Ok(WriteLockGuard {
            inner: Arc::clone(&self.inner),
        })
    }
}

impl Drop for WriteLockGuard {
    fn drop(&mut self) {
        let (mu, cv) = &*self.inner;
        let mut locked = mu.lock().unwrap_or_else(|e| e.into_inner());
        *locked = false;
        cv.notify_one();
    }
}

impl Traffic {
    pub(crate) fn new_exchange_id(&self, now_unix: i64) -> String {
        let n = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        format!("{now_unix}-{:04}", n.rem_euclid(10_000))
    }

    pub(crate) fn record(&self, flow: &Flow) {
        let Some(resp) = &flow.response else {
            return;
        };
        self.record_views(
            flow_request_view(&flow.request),
            flow_response_view(resp),
            &[],
        );
    }

    pub(crate) fn record_views(&self, rq: RequestView, rs: ResponseView, lines: &[TraceLine]) {
        if let Some(job) = self.write_views(&rq, &rs, lines)
            && let Some(q) = &self.ftsq
        {
            q.add(job);
        }
    }

    pub(crate) fn write_views(
        &self,
        rq: &RequestView,
        rs: &ResponseView,
        lines: &[TraceLine],
    ) -> Option<FtsJob> {
        let req_decoded = index_body(&rq.header, &rq.body);
        let resp_decoded = index_body(&rs.header, &rs.body);

        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let (host, tmpl, raw_url, uri) = match &rq.url {
            Some(u) => (
                uri_hostname(u).to_owned(),
                template_path(u.path()),
                u.to_string(),
                rewrite::request_uri(u).to_owned(),
            ),
            None => (String::new(), String::new(), String::new(), String::new()),
        };
        let now = unix_now();
        let id = self.new_exchange_id(now);
        let ct = rs.header.get("Content-Type");
        let req_head = request_head(rq, &uri);
        let resp_head = format!("HTTP {}\n{}", rs.status, header_lines(&rs.header));

        let mut req_b = self.spill(&rq.body, &rq.header.get("Content-Type"));
        let mut resp_b = self.spill(&rs.body, &ct);
        if let Some(idx) = req_decoded {
            req_b.index = idx;
        }
        if let Some(idx) = resp_decoded {
            resp_b.index = idx;
        }
        let trace = self.spill_trace(lines);

        let res = (|| -> Result<Option<FtsJob>, RecordError> {
            let mut tx = self
                .db
                .begin()
                .map_err(RecordError::at(RecordStep::BeginTx))?;
            tx.exec(
                "DELETE FROM exchange_rewrites WHERE exchange_id=?",
                params![id],
            )
            .map_err(RecordError::at(RecordStep::ClearRewriteTrace))?;
            tx.exec(
                "INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)\nVALUES(?,?,?,?,?,?,?,?,?,?,'')",
                params![
                    id,
                    now,
                    host,
                    rq.method,
                    tmpl,
                    raw_url,
                    rs.status,
                    ct,
                    rq.body.len() as i64,
                    rs.body.len() as i64
                ],
            )
            .map_err(RecordError::at(RecordStep::WriteIndex))?;
            let rowid = tx.last_insert_rowid();

            tx.exec(
                "INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)\nVALUES(?,?,?,?,?,?,?)",
                params![
                    id,
                    TextBytes(req_head.as_bytes()),
                    req_b.inline.as_deref(),
                    opt_nonempty(&req_b.hash),
                    TextBytes(resp_head.as_bytes()),
                    resp_b.inline.as_deref(),
                    opt_nonempty(&resp_b.hash)
                ],
            )
            .map_err(RecordError::at(RecordStep::WriteBody))?;

            for h in [&req_b.hash, &resp_b.hash] {
                if h.is_empty() {
                    continue;
                }
                tx.exec(
                    "INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)",
                    params![h, id],
                )
                .map_err(RecordError::at(RecordStep::RegisterBlobRef))?;
            }

            write_trace(&mut tx, &id, lines, &trace)?;

            let mut job = None;
            if self.fts {
                let idx = [
                    raw_url.as_str(),
                    req_head.as_str(),
                    req_b.index.as_str(),
                    resp_head.as_str(),
                    resp_b.index.as_str(),
                ]
                .join("\n");
                if self.ftsq.is_some() {
                    tx.exec(
                        "INSERT OR REPLACE INTO ex_fts_pending(rowid,id,content) VALUES(?,?,?)",
                        params![rowid, id, TextBytes(idx.as_bytes())],
                    )
                    .map_err(RecordError::at(RecordStep::QueueFullText))?;
                    job = Some(FtsJob {
                        rowid,
                        id: id.clone(),
                    });
                } else {
                    tx.exec(
                        "INSERT INTO ex_fts(rowid,content) VALUES(?,?)",
                        params![rowid, TextBytes(idx.as_bytes())],
                    )
                    .map_err(RecordError::at(RecordStep::WriteFullText))?;
                }
            }

            tx.commit().map_err(RecordError::at(RecordStep::Commit))?;
            Ok(job)
        })();

        res.unwrap_or_else(|err| {
            let (rewritten, rule_ids) = applied_rules(lines);
            if rewritten {
                error!(
                    host = %host,
                    step = %err.step.as_str(),
                    rules = ?rule_ids,
                    "[traffic] failed to record rewritten exchange"
                );
            } else {
                error!(
                    url = %raw_url,
                    step = %err.step.as_str(),
                    err = %err.source,
                    "[traffic] failed to record exchange"
                );
            }
            None
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn insert_exchange(
        &self,
        id: &str,
        ts: i64,
        host: &str,
        method: &str,
        url_template: &str,
        raw_url: &str,
        status: i32,
        content_type: &str,
        req_len: usize,
        resp_len: usize,
        req_head: &str,
        req_b: &StoredBody,
        resp_head: &str,
        resp_b: &StoredBody,
    ) -> Result<(), RecordError> {
        let mut tx = self
            .db
            .begin()
            .map_err(RecordError::at(RecordStep::BeginTx))?;

        tx.exec(
            "DELETE FROM exchange_rewrites WHERE exchange_id=?",
            params![id],
        )
        .map_err(RecordError::at(RecordStep::ClearRewriteTrace))?;

        tx.exec(
            "INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)\nVALUES(?,?,?,?,?,?,?,?,?,?,'')",
            params![
                id,
                ts,
                host,
                method,
                url_template,
                raw_url,
                status,
                content_type,
                req_len as i64,
                resp_len as i64
            ],
        )
        .map_err(RecordError::at(RecordStep::WriteIndex))?;
        let rowid = tx.last_insert_rowid();

        tx.exec(
            "INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)\nVALUES(?,?,?,?,?,?,?)",
            params![
                id,
                TextBytes(req_head.as_bytes()),
                req_b.inline.as_deref(),
                opt_nonempty(&req_b.hash),
                TextBytes(resp_head.as_bytes()),
                resp_b.inline.as_deref(),
                opt_nonempty(&resp_b.hash)
            ],
        )
        .map_err(RecordError::at(RecordStep::WriteBody))?;

        for h in [&req_b.hash, &resp_b.hash] {
            if h.is_empty() {
                continue;
            }
            tx.exec(
                "INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)",
                params![h, id],
            )
            .map_err(RecordError::at(RecordStep::RegisterBlobRef))?;
        }

        if self.fts {
            let idx = [
                raw_url,
                req_head,
                req_b.index.as_str(),
                resp_head,
                resp_b.index.as_str(),
            ]
            .join("\n");
            tx.exec(
                "INSERT INTO ex_fts(rowid,content) VALUES(?,?)",
                params![rowid, TextBytes(idx.as_bytes())],
            )
            .map_err(RecordError::at(RecordStep::WriteFullText))?;
        }

        tx.commit().map_err(RecordError::at(RecordStep::Commit))?;
        Ok(())
    }

    pub(crate) fn spill(&self, body: &[u8], content_type: &str) -> StoredBody {
        self.spill_at(body, content_type, MAX_INLINE_BODY)
    }

    pub(crate) fn spill_at(
        &self,
        body: &[u8],
        content_type: &str,
        max_inline: usize,
    ) -> StoredBody {
        if body.is_empty() {
            return StoredBody::default();
        }
        let is_text = !is_binary_body(content_type, body);
        let index_text = if is_text {
            String::from_utf8_lossy(clip_bytes(body, MAX_INDEX_BODY)).into_owned()
        } else {
            String::new()
        };
        if body.len() <= max_inline {
            return StoredBody {
                inline: Some(body.to_vec()),
                hash: String::new(),
                index: index_text,
            };
        }

        let hash = sha256_hex(body);
        let blob_dir = self.dir.join("_blobs").join("sha256").join(&hash[..2]);
        if let Err(err) = create_dir_0700(&blob_dir) {
            error!(err = %err, "[traffic] failed to create blob directory");
            return StoredBody {
                inline: Some(clip_bytes(body, BLOB_PREVIEW).to_vec()),
                hash: String::new(),
                index: index_text,
            };
        }
        let _ = enforce_mode_0700(&blob_dir);

        let blob_path = blob_dir.join(format!("{hash}.bin"));
        if !blob_path.exists() {
            if let Err(err) =
                crate::proxy::raw_tcp::write_blob_atomic(&blob_dir, &blob_path, &hash, body)
            {
                error!(hash = %hash, err = %err, "[traffic] failed to write blob");
                return StoredBody {
                    inline: Some(clip_bytes(body, BLOB_PREVIEW).to_vec()),
                    hash: String::new(),
                    index: index_text,
                };
            }
        } else if let Err(err) = enforce_mode_0600(&blob_path) {
            error!(hash = %hash, err = %err, "[traffic] failed to restrict blob");
        }

        let inline = if is_text {
            truncate_utf8(body, BLOB_PREVIEW).into_bytes()
        } else {
            binary_tag(content_type, body).into_bytes()
        };
        StoredBody {
            inline: Some(inline),
            hash,
            index: index_text,
        }
    }

    pub(crate) fn spill_trace(&self, lines: &[TraceLine]) -> Vec<StoredBody> {
        lines.iter().map(|l| self.spill(&l.after, "")).collect()
    }
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

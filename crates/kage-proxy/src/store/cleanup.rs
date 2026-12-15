//! Host deletion, reversible staging, crash recovery, incremental index reclamation,
//! full compaction, and content-addressed blob GC.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use rusqlite::{ToSql, params};
use serde::{Deserialize, Serialize};
use tracing::{error, info};

use crate::error::{BoxError, CleanupError, Error, Result};
use crate::export::archive::unique_archive_hosts;
use crate::store::sqlite_pool::{DbError, PooledConn, TxGuard, row_string};
use crate::store::{
    AUTO_VACUUM_INCREMENTAL, BLOB_REF_RE, RECLAIM_BUDGET, RECLAIM_CHUNK_PAGES, RECLAIM_MAX_STEPS,
    RECLAIM_MERGE_PAGES, RECLAIM_MERGE_STEPS, Traffic, create_dir_0700,
};

const HOST_DELETE_STAGE_JOURNAL_NAME: &str = "journal.json";

/// Staged moves, or the failure with the moves already done (to restore).
type StagePathsResult = Result<
    (Option<PathBuf>, Vec<StagedTrafficPath>),
    (CleanupError, Option<PathBuf>, Vec<StagedTrafficPath>),
>;

#[derive(Debug, Clone)]
pub(crate) struct StagedTrafficPath {
    pub source: PathBuf,
    pub staged: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HostDeleteStageJournal {
    version: i32,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    archive_id: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    task_id: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    hosts: Vec<String>,
    #[serde(default)]
    moves: Vec<HostDeleteStageMove>,
    /// Highest exchange rowid the deletion covers; absent = every row of the hosts (old journals).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    upto: Option<i64>,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HostDeleteStageMove {
    source: String,
    staged: String,
}

/// Reversible exact-host deletion stage holding the Traffic write lock and open SQLite tx
/// until [`Self::commit`] or [`Self::rollback`].
pub struct HostDeleteStage<'a> {
    traffic: &'a Traffic,
    _wmu_guard: Option<crate::store::WriteLockGuard>,
    tx: Option<TxGuard>,
    stage_dir: Option<PathBuf>,
    moves: Vec<StagedTrafficPath>,
    deleted: i64,
    done: bool,
}

impl<'a> HostDeleteStage<'a> {
    /// Number of exchange rows selected by this stage.
    pub fn deleted(&self) -> i64 {
        self.deleted
    }

    /// Discards the staged deletion, leaving the traffic store untouched.
    pub fn rollback(&mut self) -> Result<()> {
        if self.done {
            return Ok(());
        }
        let mut errs: Vec<Error> = Vec::new();
        if let Some(mut tx) = self.tx.take()
            && let Err(source) = tx.rollback()
        {
            errs.push(CleanupError::RollbackIndex { source }.into());
        }
        if let Err(re) = restore_trees(self.stage_dir.as_deref(), &self.moves) {
            errs.extend(re);
        }
        self.done = true;
        self._wmu_guard = None;
        Error::from_all(errs)
    }

    /// Makes the staged deletion permanent, reaps staged legacy trees, triggers reclaim, and runs blob GC.
    pub fn commit(&mut self) -> Result<()> {
        if self.done {
            return Ok(());
        }
        if let Some(mut tx) = self.tx.take()
            && let Err(source) = tx.commit()
        {
            let restore_res = restore_trees(self.stage_dir.as_deref(), &self.moves);
            self.done = true;
            self._wmu_guard = None;
            return Err(with_restore_errors(
                CleanupError::CommitIndexDeletion { source },
                restore_res,
            ));
        }
        if self.deleted > 0 {
            self.traffic.scope_rows_deleted();
        }
        if let Some(sd) = self.stage_dir.take() {
            self.traffic.reap_stage(sd);
        }
        self.traffic.reclaim();
        let gc_res = self.traffic.gc_blobs();
        self.done = true;
        self._wmu_guard = None;
        gc_res.map_err(|source| CleanupError::ReclaimBlob { source }.into())
    }
}

impl Drop for HostDeleteStage<'_> {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.rollback();
        }
    }
}

/// Exchanges deleted per write-lock hold by [`ArchiveHostDelete::finish`].
const ARCHIVE_DELETE_BATCH: usize = 500;

/// Exact-host deletion of a task archive: journaled under `_delete_staging` (legacy host trees
/// already moved there) but not yet applied to the index, holding no lock. Commit the archive,
/// then call [`Self::finish`]; if the archive fails call [`Self::abort`]. Dropped without either,
/// the journal stays and [`Traffic::recover_host_delete_stages`] resolves it from the archive state.
#[derive(Debug)]
pub struct ArchiveHostDelete {
    hosts: Vec<String>,
    stage_dir: Option<PathBuf>,
    moves: Vec<StagedTrafficPath>,
    /// Highest exchange rowid to delete (see [`Traffic::host_delete_mark`]).
    upto: i64,
}

impl ArchiveHostDelete {
    /// Moves the staged legacy trees back and removes the journal; the index was never touched.
    pub fn abort(self) -> Result<()> {
        match restore_trees(self.stage_dir.as_deref(), &self.moves) {
            Ok(()) => Ok(()),
            Err(errs) => Error::from_all(errs),
        }
    }

    /// Deletes the hosts' exchanges in batches of `ARCHIVE_DELETE_BATCH`, each under its own
    /// short write-lock hold so recording keeps flowing, then reaps the staged trees and runs
    /// blob GC. Returns the rows deleted. On error the journal stays, so startup recovery
    /// finishes the deletion.
    pub fn finish(self, traffic: &Traffic) -> Result<i64> {
        traffic.flush();
        let mut ids: Vec<String> = Vec::new();
        for chunk in self.hosts.chunks(500) {
            let sql = format!(
                "SELECT id FROM exchanges WHERE lower(host) IN ({}) AND rowid <= {}",
                vec!["?"; chunk.len()].join(","),
                self.upto
            );
            let args: Vec<&dyn ToSql> = chunk.iter().map(|h| h as &dyn ToSql).collect();
            traffic.db.with_conn(|c| {
                let mut stmt = c.prepare(&sql)?;
                let mut rows = stmt.query(args.as_slice())?;
                while let Some(r) = rows.next()? {
                    ids.push(row_string(r, 0)?);
                }
                Ok(())
            })?;
        }
        let mut deleted = 0i64;
        for chunk in ids.chunks(ARCHIVE_DELETE_BATCH) {
            let clause = format!("id IN ({})", vec!["?"; chunk.len()].join(","));
            let args: Vec<&dyn ToSql> = chunk.iter().map(|id| id as &dyn ToSql).collect();
            let _w = traffic.wmu.lock().unwrap_or_else(|e| e.into_inner());
            let mut tx = traffic.db.begin()?;
            let n = traffic.delete_where(&mut tx, &clause, &args)?;
            tx.commit()
                .map_err(|source| CleanupError::CommitIndexDeletion { source })?;
            if n > 0 {
                traffic.scope_rows_deleted();
            }
            deleted += n;
        }
        if let Some(sd) = self.stage_dir {
            // The rows are gone: the reaped trees must stop pinning blobs in the GC below.
            let _ = fs::remove_file(sd.join(HOST_DELETE_STAGE_JOURNAL_NAME));
            traffic.reap_stage(sd);
        }
        traffic.reclaim();
        let _w = traffic.wmu.lock().unwrap_or_else(|e| e.into_inner());
        traffic
            .gc_blobs()
            .map_err(|source| CleanupError::ReclaimBlob { source })?;
        Ok(deleted)
    }
}

impl Traffic {
    /// Removes every recorded exchange whose host contains `host` (substring LIKE).
    pub fn delete_host(&self, host: &str) -> Result<i64> {
        self.flush();
        let like = format!("%{}%", crate::store::query::escape_like(host));
        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let legacy = self.host_trees("host LIKE ? ESCAPE '\\'", &[&like as &dyn ToSql])?;
        let mut tx = self.db.begin()?;
        let n = self.delete_where(&mut tx, "host LIKE ? ESCAPE '\\'", &[&like as &dyn ToSql])?;
        let (stage_dir, moves) = match self.stage_trees(&legacy) {
            Ok(v) => v,
            Err((err, sd, mv)) => {
                return Err(with_restore_errors(err, restore_trees(sd.as_deref(), &mv)));
            }
        };
        if let Err(source) = tx.commit() {
            return Err(with_restore_errors(
                CleanupError::CommitIndexDeletion { source },
                restore_trees(stage_dir.as_deref(), &moves),
            ));
        }
        if n > 0 {
            self.scope_rows_deleted();
        }
        if let Some(sd) = stage_dir {
            self.reap_stage(sd);
        }
        if n > 0 {
            self.reclaim();
            self.gc_blobs()?;
        }
        Ok(n)
    }

    /// Removes every recorded exchange and compacts the SQLite index.
    pub fn delete_all(&self) -> Result<(i64, i64)> {
        self.flush();
        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let before = self.index_bytes();
        let trees = self.all_host_trees()?;
        let mut tx = self.db.begin()?;
        let deleted = self.delete_where(&mut tx, "1=1", &[])?;
        let (stage_dir, moves) = match self.stage_trees(&trees) {
            Ok(v) => v,
            Err((err, sd, mv)) => {
                return Err(with_restore_errors(err, restore_trees(sd.as_deref(), &mv)));
            }
        };
        if let Err(source) = tx.commit() {
            return Err(with_restore_errors(
                CleanupError::CommitIndexDeletion { source },
                restore_trees(stage_dir.as_deref(), &moves),
            ));
        }
        self.scope_rows_deleted();
        if let Some(sd) = stage_dir {
            self.reap_stage(sd);
        }
        self.gc_blobs()?;
        if let Err(err) = self.compact_index() {
            error!(err = %err, "[traffic] failed to compact index");
            return Ok((deleted, 0));
        }
        Ok((deleted, before - self.index_bytes()))
    }

    /// Removes recorded exchanges for a set of exact hosts.
    pub fn delete_hosts_exact(&self, hosts: &[String]) -> Result<i64> {
        let mut stage = self.stage_delete_hosts_exact(hosts)?;
        let deleted = stage.deleted();
        stage.commit()?;
        Ok(deleted)
    }

    /// Removes the recorded exchanges with these ids (unknown ids are skipped); returns how
    /// many went.
    pub fn delete_ids(&self, ids: &[String]) -> Result<i64> {
        self.flush();
        let _w = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let mut seen = HashSet::with_capacity(ids.len());
        let unique: Vec<&String> = ids.iter().filter(|id| seen.insert(id.as_str())).collect();
        let mut tx = self.db.begin()?;
        let mut deleted = 0i64;
        for chunk in unique.chunks(500) {
            let clause = format!("id IN ({})", vec!["?"; chunk.len()].join(","));
            let args: Vec<&dyn ToSql> = chunk.iter().map(|id| *id as &dyn ToSql).collect();
            deleted += self.delete_where(&mut tx, &clause, &args)?;
        }
        tx.commit()
            .map_err(|source| CleanupError::CommitIndexDeletion { source })?;
        if deleted > 0 {
            self.scope_rows_deleted();
            self.reclaim();
            self.gc_blobs()?;
        }
        Ok(deleted)
    }

    /// Prepares a reversible exact-host deletion stage.
    pub fn stage_delete_hosts_exact<'a>(&'a self, hosts: &[String]) -> Result<HostDeleteStage<'a>> {
        self.flush();
        let wmu_guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let unique = normalize_exact_hosts(hosts);
        // Only the trees of hosts the index records: a caller's name never maps to a
        // directory by itself (the store may share its root with the project's files).
        let legacy = self.host_trees_in(&unique)?;

        let mut tx = self.db.begin()?;
        let mut deleted = 0i64;
        for h in &unique {
            let n = self.delete_where(&mut tx, "lower(host)=?", &[h as &dyn ToSql])?;
            deleted += n;
        }

        let (stage_dir, moves) = match self.stage_trees_for_archive(&legacy, &unique, 0, 0, None) {
            Ok(v) => v,
            Err((err, sd, mv)) => {
                let _ = tx.rollback();
                return Err(with_restore_errors(err, restore_trees(sd.as_deref(), &mv)));
            }
        };

        Ok(HostDeleteStage {
            traffic: self,
            _wmu_guard: Some(wmu_guard),
            tx: Some(tx),
            stage_dir,
            moves,
            deleted,
            done: false,
        })
    }

    /// Highest exchange rowid recorded so far. Take it before `export_hosts` and pass it to
    /// [`Self::prepare_archive_host_delete`] so only exchanges the export could see are deleted.
    pub fn host_delete_mark(&self) -> Result<i64> {
        self.flush();
        Ok(self
            .db
            .query_row("SELECT coalesce(max(rowid),0) FROM exchanges", [], |r| {
                r.get(0)
            })?)
    }

    /// Journals an exact-host deletion linked to a task archive without touching the index;
    /// the write lock is held only while the legacy trees move into the stage. Only exchanges
    /// up to `upto` (a [`Self::host_delete_mark`]) are deleted.
    pub fn prepare_archive_host_delete(
        &self,
        hosts: &[String],
        archive_id: i64,
        task_id: i64,
        upto: i64,
    ) -> Result<ArchiveHostDelete> {
        if archive_id <= 0 || task_id <= 0 || upto < 0 {
            return Err(CleanupError::InvalidArchiveIds.into());
        }
        let unique = normalize_exact_hosts(hosts);
        // Only the trees of hosts the index records (see `stage_delete_hosts_exact`).
        let legacy = self.host_trees_in(&unique)?;
        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        match self.stage_trees_for_archive(&legacy, &unique, archive_id, task_id, Some(upto)) {
            Ok((stage_dir, moves)) => Ok(ArchiveHostDelete {
                hosts: unique,
                stage_dir,
                moves,
                upto,
            }),
            Err((err, sd, mv)) => Err(with_restore_errors(err, restore_trees(sd.as_deref(), &mv))),
        }
    }

    /// Resolves filesystem moves & archive journals left under `_delete_staging` after a crash.
    ///
    /// `archive_committed(archive_id, task_id)` reports whether the archive of a staged deletion
    /// committed; its errors are reported as [`CleanupError::ArchiveStateResolver`].
    pub fn recover_host_delete_stages<F>(&self, archive_committed: Option<F>) -> Result<()>
    where
        F: Fn(i64, i64) -> Result<bool, BoxError>,
    {
        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let parent = self.dir.join("_delete_staging");
        let entries = match fs::read_dir(&parent) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };

        let mut errs: Vec<Error> = Vec::new();
        let mut needs_gc = false;

        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    errs.push(e.into());
                    continue;
                }
            };
            let stage_dir = entry.path();
            if !fs::symlink_metadata(&stage_dir).is_ok_and(|m| m.is_dir()) {
                continue;
            }
            let journal_path = stage_dir.join(HOST_DELETE_STAGE_JOURNAL_NAME);
            let raw = match fs::read(&journal_path) {
                Ok(b) => b,
                // The journal is written before any tree moves and removed only once the
                // rows are gone, so a stage without one is a finished delete left to reap.
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let _ = fs::remove_dir_all(&stage_dir);
                    continue;
                }
                Err(e) => {
                    errs.push(e.into());
                    continue;
                }
            };
            let journal: HostDeleteStageJournal = match serde_json::from_slice(&raw) {
                Ok(j) => j,
                Err(source) => {
                    errs.push(
                        CleanupError::ReadStagingJournal {
                            dir: stage_dir,
                            source,
                        }
                        .into(),
                    );
                    continue;
                }
            };
            if journal.version != 1 {
                errs.push(
                    CleanupError::UnsupportedJournalVersion {
                        dir: stage_dir,
                        version: journal.version,
                    }
                    .into(),
                );
                continue;
            }

            let mut moves = Vec::with_capacity(journal.moves.len());
            let mut move_bad = false;
            for mv in &journal.moves {
                let src = PathBuf::from(&mv.source);
                let stg = PathBuf::from(&mv.staged);
                if !path_strictly_within(&self.dir, &src) || !path_strictly_within(&stage_dir, &stg)
                {
                    errs.push(
                        CleanupError::JournalPathOutOfBounds {
                            dir: stage_dir.clone(),
                        }
                        .into(),
                    );
                    move_bad = true;
                    break;
                }
                match fs::symlink_metadata(&stg) {
                    Ok(_) => moves.push(StagedTrafficPath {
                        source: src,
                        staged: stg,
                    }),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => {
                        errs.push(e.into());
                        move_bad = true;
                        break;
                    }
                }
            }
            if move_bad {
                continue;
            }

            let committed = if journal.archive_id > 0 {
                let Some(cb) = &archive_committed else {
                    errs.push(
                        CleanupError::NoArchiveStateResolver {
                            archive_id: journal.archive_id,
                        }
                        .into(),
                    );
                    continue;
                };
                match cb(journal.archive_id, journal.task_id) {
                    Ok(c) => c,
                    Err(e) => {
                        errs.push(CleanupError::ArchiveStateResolver(e).into());
                        continue;
                    }
                }
            } else if !journal.hosts.is_empty() {
                match self.hosts_have_no_exchanges(&journal.hosts) {
                    Ok(c) => c,
                    Err(e) => {
                        errs.push(e.into());
                        continue;
                    }
                }
            } else {
                false
            };

            if !committed {
                if let Err(re) = restore_trees(Some(&stage_dir), &moves) {
                    errs.extend(re);
                }
                continue;
            }

            if let Err(e) = self.delete_archived_hosts(&journal.hosts, journal.upto) {
                errs.push(e);
                continue;
            }
            if let Err(e) = fs::remove_dir_all(&stage_dir) {
                errs.push(e.into());
                continue;
            }
            needs_gc = true;
        }

        if needs_gc {
            self.reclaim();
            if let Err(e) = self.gc_blobs() {
                errs.push(e.into());
            }
        }
        Error::from_all(errs)
    }

    fn hosts_have_no_exchanges(&self, hosts: &[String]) -> Result<bool, DbError> {
        for host in hosts {
            let norm = host.trim().to_ascii_lowercase();
            let count: i32 = self.db.query_row(
                "SELECT count(*) FROM exchanges WHERE lower(host)=?",
                params![norm],
                |r| r.get(0),
            )?;
            if count > 0 {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn delete_archived_hosts(&self, hosts: &[String], upto: Option<i64>) -> Result<()> {
        let clause = match upto {
            None => "lower(host)=?".to_owned(),
            Some(upto) => format!("lower(host)=? AND rowid <= {upto}"),
        };
        let mut tx = self.db.begin()?;
        for host in hosts {
            let norm = host.trim().to_ascii_lowercase();
            self.delete_where(&mut tx, &clause, &[&norm as &dyn ToSql])?;
        }
        tx.commit()?;
        self.scope_rows_deleted();
        Ok(())
    }

    pub(crate) fn delete_where(
        &self,
        tx: &mut TxGuard,
        where_clause: &str,
        args: &[&dyn ToSql],
    ) -> Result<i64, CleanupError> {
        if self.fts {
            tx.exec(
                &format!(
                    "DELETE FROM ex_fts WHERE rowid IN (SELECT rowid FROM exchanges WHERE {where_clause})"
                ),
                args,
            )
            .map_err(|source| CleanupError::DeleteFullText { source })?;
            tx.exec(
                &format!(
                    "DELETE FROM ex_fts_pending WHERE rowid IN (SELECT rowid FROM exchanges WHERE {where_clause})"
                ),
                args,
            )
            .map_err(|source| CleanupError::DeleteFullText { source })?;
        }
        tx.exec(
            &format!(
                "DELETE FROM exchange_bodies WHERE id IN (SELECT id FROM exchanges WHERE {where_clause})"
            ),
            args,
        )
        .map_err(|source| CleanupError::DeleteBodies { source })?;
        tx.exec(
            &format!(
                "DELETE FROM stream_messages WHERE exchange_id IN (SELECT id FROM exchanges WHERE {where_clause})"
            ),
            args,
        )
        .map_err(|source| CleanupError::DeleteStreamMessages { source })?;
        tx.exec(
            &format!(
                "DELETE FROM exchange_rewrites WHERE exchange_id IN (SELECT id FROM exchanges WHERE {where_clause})"
            ),
            args,
        )
        .map_err(|source| CleanupError::DeleteRewriteTrace { source })?;
        tx.exec(
            &format!(
                "DELETE FROM blob_refs WHERE exchange_id IN (SELECT id FROM exchanges WHERE {where_clause})"
            ),
            args,
        )
        .map_err(|source| CleanupError::DeleteBlobRefs { source })?;
        tx.exec(
            &format!(
                "DELETE FROM scope_ex WHERE id IN (SELECT id FROM exchanges WHERE {where_clause})"
            ),
            args,
        )
        .map_err(|source| CleanupError::DeleteScopeRows { source })?;
        let n = tx
            .exec(&format!("DELETE FROM exchanges WHERE {where_clause}"), args)
            .map_err(|source| CleanupError::DeleteIndexRows { source })?;
        Ok(n as i64)
    }

    fn host_trees(&self, where_clause: &str, args: &[&dyn ToSql]) -> Result<Vec<PathBuf>, DbError> {
        let sql = format!("SELECT DISTINCT host FROM exchanges WHERE {where_clause}");
        self.db.with_conn(|c| {
            let mut stmt = c.prepare(&sql)?;
            let mut rows = stmt.query(args)?;
            let mut dirs = Vec::new();
            while let Some(r) = rows.next()? {
                let h = row_string(r, 0)?;
                if let Some(d) = host_dir(&self.dir, &h) {
                    dirs.push(d);
                }
            }
            Ok(dirs)
        })
    }

    /// The legacy trees of the recorded hosts among `hosts` (lowercase), one index scan per
    /// 500 hosts.
    fn host_trees_in(&self, hosts: &[String]) -> Result<Vec<PathBuf>, DbError> {
        let mut dirs = Vec::new();
        for chunk in hosts.chunks(500) {
            let clause = format!("lower(host) IN ({})", vec!["?"; chunk.len()].join(","));
            let args: Vec<&dyn ToSql> = chunk.iter().map(|h| h as &dyn ToSql).collect();
            dirs.extend(self.host_trees(&clause, &args)?);
        }
        Ok(dirs)
    }

    /// The legacy trees of every recorded host. Taken from the index, never from a directory
    /// listing: the store may live in the project data dir, beside the project's own files.
    fn all_host_trees(&self) -> Result<Vec<PathBuf>, DbError> {
        self.host_trees("1=1", &[])
    }

    fn stage_trees(&self, dirs: &[PathBuf]) -> StagePathsResult {
        self.stage_trees_for_archive(dirs, &[], 0, 0, None)
    }

    fn stage_trees_for_archive(
        &self,
        dirs: &[PathBuf],
        hosts: &[String],
        archive_id: i64,
        task_id: i64,
        upto: Option<i64>,
    ) -> StagePathsResult {
        let mut seen = HashSet::with_capacity(dirs.len());
        let mut planned: Vec<StagedTrafficPath> = Vec::with_capacity(dirs.len());
        for source in dirs {
            if !seen.insert(source.clone()) {
                continue;
            }
            match fs::symlink_metadata(source) {
                Ok(_) => planned.push(StagedTrafficPath {
                    source: source.clone(),
                    staged: PathBuf::new(),
                }),
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err((
                        CleanupError::InspectLegacyDir {
                            path: source.clone(),
                            source: e,
                        },
                        None,
                        Vec::new(),
                    ));
                }
            }
        }

        let unique_hosts = unique_archive_hosts(hosts);
        if planned.is_empty() && unique_hosts.is_empty() {
            return Ok((None, Vec::new()));
        }

        let parent = self.dir.join("_delete_staging");
        if let Err(source) = create_dir_0700(&parent) {
            return Err((CleanupError::CreateStagingDir { source }, None, Vec::new()));
        }
        let stage_dir = parent.join(format!("hosts-{}", uuid::Uuid::new_v4()));
        if let Err(source) = create_dir_0700(&stage_dir) {
            return Err((CleanupError::CreateStagingDir { source }, None, Vec::new()));
        }

        let mut journal = HostDeleteStageJournal {
            version: 1,
            archive_id,
            task_id,
            hosts: unique_hosts,
            moves: Vec::with_capacity(planned.len()),
            upto,
        };
        for (i, item) in planned.iter_mut().enumerate() {
            let base = item
                .source
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            item.staged = stage_dir.join(format!("{i}-{base}"));
            journal.moves.push(HostDeleteStageMove {
                source: item.source.to_string_lossy().into_owned(),
                staged: item.staged.to_string_lossy().into_owned(),
            });
        }
        if let Err(e) = write_host_delete_stage_journal(
            &stage_dir.join(HOST_DELETE_STAGE_JOURNAL_NAME),
            &journal,
        ) {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err((CleanupError::WriteStagingJournal(e), None, Vec::new()));
        }

        let mut moves = Vec::with_capacity(planned.len());
        for mv in planned {
            if let Err(source) = fs::rename(&mv.source, &mv.staged) {
                return Err((
                    CleanupError::MoveOutLegacyDir {
                        path: mv.source,
                        source,
                    },
                    Some(stage_dir),
                    moves,
                ));
            }
            moves.push(mv);
        }
        Ok((Some(stage_dir), moves))
    }

    fn reap_stage(&self, stage_dir: PathBuf) {
        self.spawn_reaping(move || {
            if let Err(err) = fs::remove_dir_all(&stage_dir) {
                error!(
                    dir = %stage_dir.display(),
                    err = %err,
                    "[traffic] failed to clean up legacy traffic directory"
                );
            }
        });
    }

    pub(crate) fn index_bytes(&self) -> i64 {
        let base = self.dir.join("_index").join("index.sqlite");
        let base_s = base.to_string_lossy().into_owned();
        let mut total = 0i64;
        for p in [
            base,
            PathBuf::from(format!("{base_s}-wal")),
            PathBuf::from(format!("{base_s}-shm")),
        ] {
            if let Ok(st) = fs::metadata(p) {
                total += st.len() as i64;
            }
        }
        total
    }

    pub(crate) fn compact_index(&self) -> Result<()> {
        let conn = self.db.conn()?;
        if self.fts {
            conn.exec_batch("INSERT INTO ex_fts(ex_fts) VALUES('optimize');")
                .map_err(|source| CleanupError::MergeFullText { source })?;
        }
        conn.exec_batch("PRAGMA auto_vacuum=incremental;")?;
        conn.exec_batch("VACUUM;")
            .map_err(|source| CleanupError::CompactIndex { source })?;
        let mode: i32 = conn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))?;
        self.incremental_vacuum
            .store(mode == AUTO_VACUUM_INCREMENTAL, Ordering::Release);
        conn.exec_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(|source| CleanupError::TruncateWal { source })?;
        Ok(())
    }

    /// Background incremental FTS merge + `PRAGMA incremental_vacuum(8192)` + WAL truncate.
    pub(crate) fn reclaim(&self) {
        if self
            .reclaiming
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        struct ReclaimGuard(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for ReclaimGuard {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let reclaiming = Arc::clone(&self.reclaiming);
        let db = self.db.clone();
        let wmu = Arc::clone(&self.wmu);
        let fts = self.fts;
        let inc_vac = self.incremental_vacuum.load(Ordering::Acquire);
        let closed = Arc::clone(&self.closed);
        let spawned = self.spawn_reaping(move || {
            let _reclaim_guard = ReclaimGuard(reclaiming);
            let conn = match db.conn() {
                Ok(c) => c,
                Err(err) => {
                    error!(step = "get connection", err = %err, "[traffic] failed to reclaim index space");
                    return;
                }
            };
            let deadline = Instant::now() + RECLAIM_BUDGET;
            let mut merges = RECLAIM_MERGE_STEPS;
            for step in 0.. {
                let progressed = {
                    let _g = wmu.lock().unwrap_or_else(|e| e.into_inner());
                    match reclaim_chunk(&conn, fts, inc_vac, &mut merges) {
                        Ok(p) => p,
                        Err(err) => {
                            error!(err = %err, "[traffic] failed to reclaim index space");
                            return;
                        }
                    }
                };
                if !progressed {
                    break;
                }
                if *closed.0.lock().unwrap_or_else(|e| e.into_inner()) {
                    return;
                }
                if step + 1 >= RECLAIM_MAX_STEPS {
                    info!(
                        reason = "step limit",
                        max_steps = RECLAIM_MAX_STEPS,
                        "[traffic] index space reclamation unfinished, will continue on the next deletion"
                    );
                    return;
                }
                if Instant::now() > deadline {
                    info!(
                        reason = "time budget",
                        "[traffic] index space reclamation unfinished, will continue on the next deletion"
                    );
                    return;
                }
            }
            let _g = wmu.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(err) = conn.exec_batch("PRAGMA wal_checkpoint(TRUNCATE);") {
                error!(err = %err, "[traffic] failed to truncate WAL");
            }
        });
        if !spawned {
            self.reclaiming.store(false, Ordering::Release);
        }
    }

    pub(crate) fn gc_blobs(&self) -> Result<(), DbError> {
        let mut refs: HashSet<String> = self.db.with_conn(|c| {
            let mut stmt = c.prepare("SELECT DISTINCT hash FROM blob_refs")?;
            let mut rows = stmt.query([])?;
            let mut set = HashSet::new();
            while let Some(r) = rows.next()? {
                set.insert(row_string(r, 0)?);
            }
            Ok(set)
        })?;
        self.legacy_blob_refs(&mut refs)?;

        let root = self.dir.join("_blobs").join("sha256");
        if !root.exists() {
            return Ok(());
        }
        let mut buckets = Vec::new();
        gc_walk_blobs(&root, &root, &refs, &mut buckets);
        buckets.sort_by_key(|b| std::cmp::Reverse(b.as_os_str().len()));
        for b in buckets {
            let _ = fs::remove_dir(b);
        }
        Ok(())
    }

    fn legacy_blob_refs(&self, refs: &mut HashSet<String>) -> Result<(), DbError> {
        // Trees of a pending archive delete still have their rows (and may be restored).
        for stage in self.pending_archive_stages() {
            walk_legacy_refs(&stage, &stage, &BLOB_REF_RE, refs);
        }
        let n: i32 =
            self.db
                .query_row("SELECT COUNT(*) FROM exchanges WHERE path<>''", [], |r| {
                    r.get(0)
                })?;
        if n == 0 {
            return Ok(());
        }
        walk_legacy_refs(&self.dir, &self.dir, &BLOB_REF_RE, refs);
        Ok(())
    }

    /// Stage dirs of archive deletes not yet finished (journal with an archive id).
    fn pending_archive_stages(&self) -> Vec<PathBuf> {
        let Ok(entries) = fs::read_dir(self.dir.join("_delete_staging")) else {
            return Vec::new();
        };
        entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
                    && fs::read(p.join(HOST_DELETE_STAGE_JOURNAL_NAME))
                        .ok()
                        .and_then(|raw| serde_json::from_slice::<HostDeleteStageJournal>(&raw).ok())
                        .is_some_and(|j| j.archive_id > 0)
            })
            .collect()
    }
}

fn reclaim_chunk(conn: &PooledConn, fts: bool, inc_vac: bool, merges: &mut i32) -> Result<bool> {
    let mut progressed = false;
    if fts && *merges > 0 {
        conn.exec(
            "INSERT INTO ex_fts(ex_fts, rank) VALUES('merge', ?)",
            params![-RECLAIM_MERGE_PAGES],
        )
        .map_err(|source| CleanupError::MergeFullText { source })?;
        *merges -= 1;
        progressed = true;
    }
    if !inc_vac {
        return Ok(progressed);
    }
    let before: i32 = conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
    if before == 0 {
        return Ok(progressed);
    }
    // P1-4: use `exec` (exec_drain) instead of `exec_batch` so every result row of
    // `PRAGMA incremental_vacuum(N)` is stepped and all N pages are reclaimed.
    conn.exec(
        &format!("PRAGMA incremental_vacuum({RECLAIM_CHUNK_PAGES})"),
        [],
    )
    .map_err(|source| CleanupError::ReclaimFreePages { source })?;
    let after: i32 = conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
    Ok(progressed || after < before)
}

fn gc_walk_blobs(dir: &Path, root: &Path, refs: &HashSet<String>, buckets: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if p != root {
                buckets.push(p.clone());
            }
            gc_walk_blobs(&p, root, refs, buckets);
        } else if let Some(name) = entry.file_name().to_str() {
            if name.ends_with(".tmp") {
                continue;
            }
            let h = name
                .strip_suffix(".zst")
                .or_else(|| name.strip_suffix(".bin"))
                .unwrap_or(name);
            if !refs.contains(h) {
                let _ = fs::remove_file(&p);
            }
        }
    }
}

fn walk_legacy_refs(dir: &Path, root: &Path, re: &regex::bytes::Regex, refs: &mut HashSet<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if meta.is_dir() {
            if p != root && name_s.starts_with('_') {
                continue;
            }
            walk_legacy_refs(&p, root, re, refs);
        } else if (name_s == "request.http" || name_s == "response.http")
            && let Ok(bytes) = fs::read(&p)
        {
            for caps in re.captures_iter(&bytes) {
                refs.insert(String::from_utf8_lossy(&caps[1]).into_owned());
            }
        }
    }
}

/// `hosts` trimmed and ASCII-lowercased (as SQLite `lower()`), empty ones dropped, first
/// occurrence kept.
fn normalize_exact_hosts(hosts: &[String]) -> Vec<String> {
    let mut unique = Vec::with_capacity(hosts.len());
    let mut seen = HashSet::with_capacity(hosts.len());
    for h in hosts {
        let norm = h.trim().to_ascii_lowercase();
        if !norm.is_empty() && seen.insert(norm.clone()) {
            unique.push(norm);
        }
    }
    unique
}

fn sanitize(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '/' | '\\' | ':' | '?' | '*' | '"' | '<' | '>' | '|') {
            out.push('_');
        } else {
            out.push(c);
        }
    }
    if out.is_empty() || out == "_" {
        return "root".to_owned();
    }
    if out.len() > 120 {
        // Slice safely on UTF-8 boundary (all hostnames are ASCII in practice).
        let mut end = 120;
        while end > 0 && !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
    }
    out
}

/// Data-dir entries without a `_` prefix that belong to the project, not to a legacy host
/// tree (kept in step with the daemon's confinement list).
const PROJECT_NAMES: [&str; 4] = ["kage.toml", "scope.toml", "links.toml", "scan"];

fn host_dir(root: &Path, host: &str) -> Option<PathBuf> {
    let name = sanitize(host);
    let lower = name.to_lowercase();
    // Every `_` name is internal (store, vault, daemon state), never a host tree.
    if name == "."
        || name == ".."
        || lower.starts_with('_')
        || PROJECT_NAMES.contains(&lower.as_str())
    {
        return None;
    }
    let dir = root.join(&name);
    if !path_within(root, &dir) || dir == root {
        return None;
    }
    Some(dir)
}

pub(crate) fn path_within(root: &Path, candidate: &Path) -> bool {
    let Ok(root_abs) = absolutize(root) else {
        return false;
    };
    let Ok(cand_abs) = absolutize(candidate) else {
        return false;
    };
    cand_abs.starts_with(&root_abs)
}

pub(crate) fn path_strictly_within(root: &Path, candidate: &Path) -> bool {
    let Ok(root_abs) = absolutize(root) else {
        return false;
    };
    let Ok(cand_abs) = absolutize(candidate) else {
        return false;
    };
    cand_abs.starts_with(&root_abs) && cand_abs != root_abs
}

fn absolutize(p: &Path) -> io::Result<PathBuf> {
    let raw = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()?.join(p)
    };
    Ok(normalize_lexically(&raw))
}

/// `p` without `.` components and with each `..` folded into the component before it (a `..`
/// right under the root stays at the root, a leading one of a relative path is kept); `.` when
/// nothing is left. Symlinks are not resolved.
pub(crate) fn normalize_lexically(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                Some(Component::ParentDir | Component::CurDir) | None => out.push(".."),
            },
            c => out.push(c),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

fn write_host_delete_stage_journal(
    path: &Path,
    journal: &HostDeleteStageJournal,
) -> io::Result<()> {
    use std::io::Write;
    let raw = serde_json::to_vec(journal).map_err(io::Error::other)?;
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)?
    };
    #[cfg(not(unix))]
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)?;
    file.write_all(&raw)?;
    file.sync_all()?;
    Ok(())
}

/// Moves staged trees back, then removes `stage_dir` when every move succeeded.
fn restore_trees(stage_dir: Option<&Path>, moves: &[StagedTrafficPath]) -> Result<(), Vec<Error>> {
    let mut errs: Vec<Error> = Vec::new();
    for mv in moves.iter().rev() {
        match fs::symlink_metadata(&mv.source) {
            Ok(_) => {
                errs.push(
                    CleanupError::RestoreDestinationExists {
                        path: mv.source.clone(),
                    }
                    .into(),
                );
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                errs.push(
                    CleanupError::InspectRestoreDestination {
                        path: mv.source.clone(),
                        source,
                    }
                    .into(),
                );
                continue;
            }
        }
        if let Err(source) = fs::rename(&mv.staged, &mv.source) {
            errs.push(
                CleanupError::Restore {
                    path: mv.source.clone(),
                    source,
                }
                .into(),
            );
        }
    }
    if errs.is_empty()
        && let Some(sd) = stage_dir
        && let Err(source) = fs::remove_dir_all(sd)
    {
        errs.push(CleanupError::RemoveStage { source }.into());
    }
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

/// `err` followed by the failures of restoring the staged trees, if any.
fn with_restore_errors(err: impl Into<Error>, restored: Result<(), Vec<Error>>) -> Error {
    match restored {
        Ok(()) => err.into(),
        Err(restore_errs) => {
            let mut errs = Vec::with_capacity(restore_errs.len() + 1);
            errs.push(err.into());
            errs.extend(restore_errs);
            Error::Multiple(errs)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, mpsc};
    use std::thread;
    use std::time::Duration;

    use kage_scope::{ScopeFile, ScopeRules};

    use crate::error::BoxError;

    use crate::{BodySide, PageQuery, RawExchange, ScopeFilter, Traffic, TrafficOptions};

    #[test]
    fn delete_ids_serializes_with_concurrent_spills_and_scope_view() {
        let dir = std::env::temp_dir().join(format!(
            "kage-del-ids-{}-{}",
            std::process::id(),
            crate::store::unix_now()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open");
        let rules = ScopeRules::parse(&ScopeFile {
            include: vec!["https://app.test".into()],
            exclude: Vec::new(),
            locked: false,
            enforce: false,
        })
        .expect("scope");
        tr.set_scope(Some(rules)).expect("set_scope");

        let mut to_delete = Vec::new();
        for i in 0..10u8 {
            let id = tr
                .record_raw(RawExchange {
                    method: "GET".into(),
                    url: format!("https://app.test/del/{i}"),
                    status: 200,
                    response_headers: vec![("Content-Type".into(), "text/plain".into())],
                    response_body: vec![b'a' + i; 270 * 1024],
                    ..RawExchange::default()
                })
                .expect("seed");
            to_delete.push(id);
        }
        tr.scope_sync().expect("initial sync");

        let tr_w = Arc::clone(&tr);
        let writer = thread::spawn(move || {
            let mut kept = Vec::new();
            for i in 0..10u8 {
                let mut body = vec![b'k'; 270 * 1024];
                body[0] = i;
                let id = tr_w
                    .record_raw(RawExchange {
                        method: "GET".into(),
                        url: format!("https://app.test/keep/{i}"),
                        status: 200,
                        response_headers: vec![("Content-Type".into(), "text/plain".into())],
                        response_body: body,
                        ..RawExchange::default()
                    })
                    .expect("write keep");
                kept.push((id, i));
            }
            kept
        });

        for id in to_delete {
            tr.delete_ids(&[id]).expect("delete_ids");
        }
        let kept = writer.join().expect("writer");

        // Every concurrently written large blob must still exist and be readable.
        for (id, tag) in &kept {
            let body = tr
                .read_body(id, BodySide::Resp, false, 0, 16)
                .expect("kept blob intact");
            assert_eq!(body.data[0], *tag);
            assert_eq!(
                tr.exchange_in_scope(id).expect("in_scope"),
                Some(true),
                "reused rowid exchange {id} must not be hidden from ScopeFilter::In"
            );
        }
        let page = tr
            .list(
                &PageQuery {
                    scope: ScopeFilter::In,
                    ..PageQuery::default()
                },
                None,
                50,
            )
            .expect("list");
        assert_eq!(page.total, kept.len() as i64);

        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A store in a fresh temp dir with 3 exchanges on `a.test` and 1 on `b.test`.
    fn seeded(name: &str) -> (Arc<Traffic>, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "kage-{name}-{}-{}",
            std::process::id(),
            crate::store::unix_now()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open");
        for url in [
            "https://a.test/0",
            "https://a.test/1",
            "https://a.test/2",
            "https://b.test/0",
        ] {
            record(&tr, url);
        }
        (tr, dir)
    }

    fn record(tr: &Traffic, url: &str) {
        tr.record_raw(RawExchange {
            method: "GET".into(),
            url: url.into(),
            status: 200,
            ..RawExchange::default()
        })
        .expect("record");
    }

    fn has_rows(tr: &Traffic, host: &str) -> bool {
        !tr.hosts_have_no_exchanges(&[host.into()]).expect("count")
    }

    fn staging_entries(dir: &Path) -> Vec<PathBuf> {
        match std::fs::read_dir(dir.join("_delete_staging")) {
            Ok(rd) => rd.map(|e| e.expect("entry").path()).collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => panic!("read _delete_staging: {e}"),
        }
    }

    #[test]
    fn archive_host_delete_holds_no_write_lock_until_finish() {
        let (tr, dir) = seeded("arch-del");
        let mark = tr.host_delete_mark().expect("mark");
        let p = tr
            .prepare_archive_host_delete(&[" A.test ".into()], 7, 9, mark)
            .expect("prepare");
        let staged = staging_entries(&dir);
        assert_eq!(staged.len(), 1, "{staged:?}");
        assert!(
            staged[0]
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("hosts-"))
        );
        let journal = std::fs::read_to_string(staged[0].join("journal.json")).expect("journal");
        assert!(
            journal.contains(r#""archive_id":7,"task_id":9,"hosts":["a.test"]"#),
            "{journal}"
        );
        assert!(journal.contains(&format!(r#""upto":{mark}"#)), "{journal}");

        // Recording goes on while the deletion is pending.
        let (tx, rx) = mpsc::channel();
        let tr_w = Arc::clone(&tr);
        thread::spawn(move || {
            record(&tr_w, "https://b.test/1");
            let _ = tx.send(());
        });
        rx.recv_timeout(Duration::from_secs(5))
            .expect("recording blocked by a pending archive delete");
        assert!(has_rows(&tr, "a.test"));

        assert_eq!(p.finish(&tr).expect("finish"), 3);
        assert!(!has_rows(&tr, "a.test"));
        assert!(has_rows(&tr, "b.test"));
        tr.close().expect("close");
        assert!(staging_entries(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn archive_host_delete_abort_keeps_rows_and_journal_goes() {
        let (tr, dir) = seeded("arch-abort");
        let mark = tr.host_delete_mark().expect("mark");
        let p = tr
            .prepare_archive_host_delete(&["a.test".into()], 7, 9, mark)
            .expect("prepare");
        p.abort().expect("abort");
        let ids = tr
            .db
            .with_conn(|c| {
                c.query_row(
                    "SELECT count(*) FROM exchanges WHERE lower(host)='a.test'",
                    [],
                    |r| r.get::<_, i64>(0),
                )
                .map_err(Into::into)
            })
            .expect("count");
        assert_eq!(ids, 3);
        assert!(staging_entries(&dir).is_empty());
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn archive_host_delete_left_journal_is_recovered() {
        for committed in [true, false] {
            let (tr, dir) = seeded(&format!("arch-recover-{committed}"));
            let mark = tr.host_delete_mark().expect("mark");
            let p = tr
                .prepare_archive_host_delete(&["a.test".into()], 7, 9, mark)
                .expect("prepare");
            drop(p);
            assert_eq!(staging_entries(&dir).len(), 1);
            tr.recover_host_delete_stages(Some(|a: i64, t: i64| {
                assert_eq!((a, t), (7, 9));
                Ok::<_, BoxError>(committed)
            }))
            .expect("recover");
            assert_eq!(has_rows(&tr, "a.test"), !committed);
            assert!(has_rows(&tr, "b.test"));
            assert!(staging_entries(&dir).is_empty());
            tr.close().expect("close");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    fn count_rows(tr: &Traffic, host: &str) -> i64 {
        tr.db
            .with_conn(|c| {
                c.query_row(
                    "SELECT count(*) FROM exchanges WHERE lower(host)=?",
                    [host],
                    |r| r.get::<_, i64>(0),
                )
                .map_err(Into::into)
            })
            .expect("count")
    }

    #[test]
    fn archive_host_delete_keeps_rows_recorded_after_the_mark() {
        let (tr, dir) = seeded("arch-mark");
        let mark = tr.host_delete_mark().expect("mark");
        let p = tr
            .prepare_archive_host_delete(&["a.test".into()], 7, 9, mark)
            .expect("prepare");
        record(&tr, "https://a.test/late");
        assert_eq!(p.finish(&tr).expect("finish"), 3);
        assert!(has_rows(&tr, "a.test"));
        assert_eq!(count_rows(&tr, "a.test"), 1);
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);

        // Same through crash recovery.
        let (tr, dir) = seeded("arch-mark-recover");
        let mark = tr.host_delete_mark().expect("mark");
        let p = tr
            .prepare_archive_host_delete(&["a.test".into()], 7, 9, mark)
            .expect("prepare");
        drop(p);
        record(&tr, "https://a.test/late");
        tr.flush();
        tr.recover_host_delete_stages(Some(|_, _| Ok::<_, BoxError>(true)))
            .expect("recover");
        assert_eq!(count_rows(&tr, "a.test"), 1);
        assert!(staging_entries(&dir).is_empty());
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);

        // A mark taken on an empty store bounds the delete too: nothing existed to archive.
        let dir = std::env::temp_dir().join(format!(
            "kage-arch-mark-empty-{}-{}",
            std::process::id(),
            crate::store::unix_now()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open");
        let mark = tr.host_delete_mark().expect("mark");
        assert_eq!(mark, 0, "empty store");
        let p = tr
            .prepare_archive_host_delete(&["a.test".into()], 7, 9, mark)
            .expect("prepare");
        record(&tr, "https://a.test/late");
        assert_eq!(p.finish(&tr).expect("finish"), 0);
        assert_eq!(count_rows(&tr, "a.test"), 1);
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn archive_host_delete_pending_stage_keeps_legacy_blobs() {
        let (tr, dir) = seeded("arch-blobs");
        tr.flush();
        tr.db
            .with_conn(|c| {
                c.execute(
                    "UPDATE exchanges SET path='a.test/x' WHERE lower(host)='a.test'",
                    [],
                )
                .map_err(Into::into)
            })
            .expect("set path");
        let h = "ab".repeat(32);
        let resp = dir.join("a.test").join("x").join("response.http");
        std::fs::create_dir_all(resp.parent().expect("parent")).expect("mkdir tree");
        std::fs::write(&resp, format!("HTTP/1.1 200 OK\r\n\r\n@blob sha256:{h}")).expect("resp");
        let blob = dir
            .join("_blobs")
            .join("sha256")
            .join("ab")
            .join(format!("{h}.zst"));
        std::fs::create_dir_all(blob.parent().expect("parent")).expect("mkdir blobs");
        std::fs::write(&blob, b"blob").expect("blob");

        let mark = tr.host_delete_mark().expect("mark");
        let p = tr
            .prepare_archive_host_delete(&["a.test".into()], 7, 9, mark)
            .expect("prepare");
        assert!(!dir.join("a.test").exists(), "tree not staged");

        tr.delete_host("b.test").expect("delete b.test");
        assert!(
            blob.exists(),
            "GC dropped a blob a pending stage references"
        );

        p.abort().expect("abort");
        assert!(resp.exists());
        assert!(blob.exists());
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_hosts_runs_while_write_lock_held() {
        let (tr, dir) = seeded("export-nolock");
        tr.flush();
        let out = dir.join("export-out");
        let g = tr.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let (tx, rx) = mpsc::channel();
        let tr_e = Arc::clone(&tr);
        let out_e = out.clone();
        thread::spawn(move || {
            let _ = tx.send(
                tr_e.export_hosts(&["a.test".into()], &out_e)
                    .map_err(|e| e.to_string()),
            );
        });
        let res = rx.recv_timeout(Duration::from_secs(5));
        drop(g);
        assert_eq!(res, Ok(Ok(3)));
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

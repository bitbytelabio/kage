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
use tracing::{error, info, warn};

use crate::error::{BoxError, CleanupError, Error, Result};
use crate::export::archive::unique_archive_hosts;
use crate::store::sqlite_pool::{DbError, PooledConn, SqlitePool, TxGuard, row_string};
use crate::store::text_index::{OPTIMIZE_SQL, delete_entries};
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
    /// Recorded exchanges read files of the tree when it was staged.
    pub referenced: bool,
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
    /// The export an archive deletion covers ([`Traffic::export_hosts_to_delete`]). Older
    /// journals name a row id instead, which SQLite may have given to another exchange since.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mark: Option<i64>,
    /// That row id, for an older version reading this journal: 0, so that it deletes nothing.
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
    #[serde(default)]
    referenced: bool,
}

/// A stage found by [`Traffic::recover_host_delete_stages`], its rows dealt with.
struct LeftStage {
    dir: PathBuf,
    moves: Vec<StagedTrafficPath>,
    /// The exchanges of its hosts are deleted.
    deleted: bool,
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
    /// The export it covers ([`Traffic::export_hosts_to_delete`]).
    mark: i64,
    db: SqlitePool,
}

impl ArchiveHostDelete {
    /// Moves the staged legacy trees back and removes the journal; the index was never touched.
    /// A tree whose exchanges were deleted meanwhile stays in the stage, for the recovery on the
    /// next start to remove.
    pub fn abort(self) -> Result<()> {
        let mut stage_dir = self.stage_dir;
        let mut moves = self.moves;
        if let Ok(in_use) = trees_in_use(&self.db) {
            let all = moves.len();
            moves.retain(|mv| !mv.referenced || mv.is_in(&in_use));
            stage_dir = stage_dir.filter(|_| moves.len() == all);
        }
        restore_trees(stage_dir.as_deref(), &moves).or_else(Error::from_all)?;
        self.db
            .exec("DELETE FROM archive_exports WHERE mark=?", [self.mark])?;
        Ok(())
    }

    /// Deletes the hosts' exchanges in batches of `ARCHIVE_DELETE_BATCH`, each under its own
    /// short write-lock hold so recording keeps flowing, then reaps the staged trees and runs
    /// blob GC. Returns the rows deleted. On error the journal stays, so startup recovery
    /// finishes the deletion.
    pub fn finish(self, traffic: &Traffic) -> Result<i64> {
        let ids = traffic.exported_ids(&self.hosts, self.mark)?;
        let mut deleted = 0i64;
        for chunk in ids.chunks(ARCHIVE_DELETE_BATCH) {
            let _w = traffic.wmu.lock().unwrap_or_else(|e| e.into_inner());
            deleted += traffic.delete_exported(chunk, self.mark)?;
        }
        let _w = traffic.wmu.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sd) = self.stage_dir
            && traffic.reap_stage(sd)
        {
            traffic
                .db
                .exec("DELETE FROM archive_exports WHERE mark=?", [self.mark])?;
        }
        traffic.reclaim();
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
        self.upgrade_hosts("host LIKE ? ESCAPE '\\'", &[&like as &dyn ToSql])?;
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

    /// Deletes recorded exchanges older than `cutoff` (Unix seconds), except those whose id is
    /// in `keep` and those whose tag starts with a prefix in `keep_tag_prefixes`; batches of
    /// 500 each run under their own write lock. Returns how many went.
    pub fn delete_older_than(
        &self,
        cutoff: i64,
        keep: &[String],
        keep_tag_prefixes: &[String],
    ) -> Result<i64> {
        self.flush();
        let keep_list = serde_json::Value::from(keep).to_string();
        let prefix_list = serde_json::Value::from(keep_tag_prefixes).to_string();
        let mut deleted = 0i64;
        loop {
            let _w = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
            let ids: Vec<String> = self.db.with_conn(|c| {
                let mut stmt = c.prepare(
                    "SELECT id FROM exchanges WHERE ts < ?1 \
                     AND id NOT IN (SELECT value FROM json_each(?2)) \
                     AND NOT EXISTS (SELECT 1 FROM json_each(?3) p \
                     WHERE substr(exchanges.tag, 1, length(p.value)) = p.value) \
                     ORDER BY ts ASC, id ASC LIMIT 500",
                )?;
                let mut rows = stmt.query(params![cutoff, keep_list, prefix_list])?;
                let mut ids = Vec::new();
                while let Some(r) = rows.next()? {
                    ids.push(row_string(r, 0)?);
                }
                Ok(ids)
            })?;
            if ids.is_empty() {
                break;
            }
            let batch = serde_json::Value::from(ids.as_slice()).to_string();
            let mut tx = self.db.begin()?;
            let n = self.delete_where(
                &mut tx,
                "id IN (SELECT value FROM json_each(?))",
                &[&batch as &dyn ToSql],
            )?;
            tx.commit()
                .map_err(|source| CleanupError::CommitIndexDeletion { source })?;
            deleted += n;
            if n == 0 {
                break;
            }
        }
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
        let unique = normalize_exact_hosts(hosts);
        self.upgrade_exact_hosts(&unique)?;
        let wmu_guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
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

    /// [`Traffic::upgrade_hosts`] for exact lowercase names.
    pub(crate) fn upgrade_exact_hosts(&self, hosts: &[String]) -> Result<()> {
        let list = serde_json::Value::from(hosts).to_string();
        self.upgrade_hosts("lower(host) IN (SELECT value FROM json_each(?))", &[&list])
    }

    /// Notes `exported`, the id and host of each exchange of an export, for a later deletion;
    /// returns the mark that names it.
    pub(crate) fn note_export<'e>(
        &self,
        exported: impl Iterator<Item = (&'e str, &'e str)>,
    ) -> Result<i64> {
        // Random: a power failure can lose the rows of a mark that a journal names, and no
        // later export may take its place.
        let mark = (uuid::Uuid::new_v4().as_u128() >> 65) as i64;
        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let mut tx = self.db.begin()?;
        for (id, host) in exported {
            tx.exec(
                "INSERT OR IGNORE INTO archive_exports(mark,id,host) VALUES(?,?,?)",
                params![mark, id, host.to_ascii_lowercase()],
            )?;
        }
        tx.commit()?;
        Ok(mark)
    }

    /// The exchanges export `mark` holds of `hosts`.
    fn exported_ids(&self, hosts: &[String], mark: i64) -> Result<Vec<String>, DbError> {
        let hosts = serde_json::Value::from(hosts).to_string();
        self.db.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id FROM archive_exports WHERE mark=? AND host IN (SELECT value FROM json_each(?))",
            )?;
            stmt.query_map(params![mark, hosts], |r| row_string(r, 0))?
                .collect::<rusqlite::Result<_>>()
                .map_err(DbError::from)
        })
    }

    /// Deletes those of `ids` that export `mark` still names: not an exchange restored from an
    /// archive since. The caller holds the write lock.
    fn delete_exported(&self, ids: &[String], mark: i64) -> Result<i64> {
        let list = serde_json::Value::from(ids).to_string();
        let mut tx = self.db.begin()?;
        let deleted = self.delete_where(
            &mut tx,
            "id IN (SELECT x.id FROM json_each(?) j JOIN archive_exports x ON x.mark=? AND x.id=j.value)",
            &[&list, &mark],
        )?;
        tx.commit()
            .map_err(|source| CleanupError::CommitIndexDeletion { source })?;
        if deleted > 0 {
            self.scope_rows_deleted();
        }
        Ok(deleted)
    }

    /// Takes the exchanges `ids`, just restored from an archive, out of every pending deletion.
    pub(crate) fn keep_restored(tx: &TxGuard, ids: &[&str]) -> Result<(), DbError> {
        tx.exec(
            "DELETE FROM archive_exports WHERE id IN (SELECT value FROM json_each(?))",
            [serde_json::Value::from(ids).to_string()],
        )?;
        Ok(())
    }

    /// Journals an exact-host deletion linked to a task archive without touching the index;
    /// the write lock is held only while the legacy trees move into the stage. Only exchanges
    /// export `mark` ([`Self::export_hosts_to_delete`]) holds are deleted.
    pub fn prepare_archive_host_delete(
        &self,
        hosts: &[String],
        archive_id: i64,
        task_id: i64,
        mark: i64,
    ) -> Result<ArchiveHostDelete> {
        if archive_id <= 0 || task_id <= 0 {
            return Err(CleanupError::InvalidArchiveIds.into());
        }
        let unique = normalize_exact_hosts(hosts);
        // Only the trees of hosts the index records (see `stage_delete_hosts_exact`).
        let legacy = self.host_trees_in(&unique)?;
        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        match self.stage_trees_for_archive(&legacy, &unique, archive_id, task_id, Some(mark)) {
            Ok((stage_dir, moves)) => Ok(ArchiveHostDelete {
                hosts: unique,
                stage_dir,
                moves,
                mark,
                db: self.db.clone(),
            }),
            Err((err, sd, mv)) => Err(with_restore_errors(err, restore_trees(sd.as_deref(), &mv))),
        }
    }

    /// Resolves filesystem moves & archive journals left under `_delete_staging` after a crash.
    /// Exports without a journal are forgotten, so call it before the first
    /// [`Self::export_hosts_to_delete`].
    ///
    /// Trees come back only with the exchanges that read them. Only the exchanges the journal's
    /// export names are deleted; when it names none, those there are stay, with a warning.
    ///
    /// `archive_committed(archive_id, task_id)` reports whether the archive of a staged deletion
    /// committed; its errors are reported as [`CleanupError::ArchiveStateResolver`].
    pub fn recover_host_delete_stages<F>(&self, archive_committed: Option<F>) -> Result<()>
    where
        F: Fn(i64, i64) -> Result<bool, BoxError>,
    {
        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let parent = self.dir.join("_delete_staging");
        let entries: Vec<_> = match fs::read_dir(&parent) {
            Ok(e) => e.collect(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e.into()),
        };

        let mut errs: Vec<Error> = Vec::new();
        let mut stages: Vec<LeftStage> = Vec::new();
        let mut marks: Vec<(PathBuf, i64)> = Vec::new();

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

            if let Some(mark) = journal.mark {
                marks.push((stage_dir.clone(), mark));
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
                        referenced: mv.referenced,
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

            if journal.archive_id > 0 {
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
                    Ok(true) => {
                        if let Err(e) = self.delete_archived(&journal) {
                            errs.push(e);
                            continue;
                        }
                    }
                    Ok(false) => {}
                    Err(e) => {
                        errs.push(CleanupError::ArchiveStateResolver(e).into());
                        continue;
                    }
                }
            }
            match self.hosts_have_no_exchanges(&journal.hosts) {
                Ok(none) => stages.push(LeftStage {
                    dir: stage_dir,
                    moves,
                    deleted: none && !journal.hosts.is_empty(),
                }),
                Err(e) => errs.push(e.into()),
            }
        }

        if !stages.is_empty() {
            if let Err(e) = self.settle_stages(stages, &mut errs) {
                errs.push(e.into());
            }
            self.reclaim();
            if let Err(e) = self.gc_blobs() {
                errs.push(e.into());
            }
        }
        let used: Vec<i64> = marks
            .into_iter()
            .filter(|(dir, _)| dir.exists())
            .map(|(_, mark)| mark)
            .collect();
        self.db.exec(
            "DELETE FROM archive_exports WHERE mark NOT IN (SELECT value FROM json_each(?))",
            [serde_json::Value::from(used).to_string()],
        )?;
        Error::from_all(errs)
    }

    /// Deletes what the journal of a committed archive covers, if it still tells.
    fn delete_archived(&self, journal: &HostDeleteStageJournal) -> Result<()> {
        let mark = journal.mark.unwrap_or_default();
        let ids = self.exported_ids(&journal.hosts, mark)?;
        for chunk in ids.chunks(ARCHIVE_DELETE_BATCH) {
            self.delete_exported(chunk, mark)?;
        }
        if ids.is_empty() && !self.hosts_have_no_exchanges(&journal.hosts)? {
            warn!(
                archive = journal.archive_id,
                hosts = ?journal.hosts,
                "[traffic] exchanges of archived hosts kept: the unfinished deletion does not name them"
            );
        }
        Ok(())
    }

    /// Moves the trees of `stages` back that belong to exchanges still there, or to none, and
    /// removes the stages with the others.
    fn settle_stages(&self, stages: Vec<LeftStage>, errs: &mut Vec<Error>) -> Result<(), DbError> {
        if !self.sync_index()? {
            warn!(
                "[traffic] staged host deletions left until the next start: the index is being read"
            );
            return Ok(());
        }
        let in_use = trees_in_use(&self.db)?;
        for mut stage in stages {
            stage
                .moves
                .retain(|mv| mv.is_in(&in_use) || !(stage.deleted || mv.referenced));
            if let Err(e) = restore_trees(Some(&stage.dir), &stage.moves) {
                errs.extend(e);
            }
        }
        Ok(())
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

    /// Deletes the exchanges `where_clause` selects with everything that belongs to them.
    pub(crate) fn delete_where(
        &self,
        tx: &mut TxGuard,
        where_clause: &str,
        args: &[&dyn ToSql],
    ) -> Result<i64, CleanupError> {
        if self.fts {
            delete_entries(tx, where_clause, args)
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
        for table in ["exchange_versions", "stream_message_edits", "open_streams"] {
            tx.exec(
                &format!(
                    "DELETE FROM {table} WHERE exchange_id IN (SELECT id FROM exchanges WHERE {where_clause})"
                ),
                args,
            )
            .map_err(|source| CleanupError::DeleteVersions { source })?;
        }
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
        mark: Option<i64>,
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
                    referenced: false,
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

        if !planned.is_empty() {
            match trees_in_use(&self.db) {
                Ok(in_use) => {
                    for mv in &mut planned {
                        mv.referenced = mv.is_in(&in_use);
                    }
                }
                Err(source) => {
                    return Err((CleanupError::DeleteIndexRows { source }, None, Vec::new()));
                }
            }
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
            mark,
            upto: mark.map(|_| 0),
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
                referenced: item.referenced,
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

    /// Brings every commit so far to disk, which `synchronous=NORMAL` leaves to checkpoints, and
    /// tells whether that worked: not while a reader holds on to an older state. Files that
    /// deleted rows referred to go only after it, or a power failure could bring back the rows
    /// without them. The caller holds the write lock.
    fn sync_index(&self) -> Result<bool, DbError> {
        self.db.query_row("PRAGMA wal_checkpoint(FULL)", [], |r| {
            let (busy, frames, done): (i64, i64, i64) = (r.get(0)?, r.get(1)?, r.get(2)?);
            Ok(busy == 0 && frames == done)
        })
    }

    /// Removes the staged trees of a committed deletion in the background. The journal goes
    /// first: a stage without one is a finished deletion, which recovery reaps and which pins
    /// no blobs. `false`: the stage stays for recovery.
    fn reap_stage(&self, stage_dir: PathBuf) -> bool {
        match self.sync_index() {
            Ok(true) => {}
            Ok(false) => {
                warn!(dir = %stage_dir.display(), "[traffic] legacy traffic directory left until the next start: the index is being read");
                return false;
            }
            Err(err) => {
                error!(dir = %stage_dir.display(), err = %err, "[traffic] legacy traffic directory left until the next start");
                return false;
            }
        }
        let _ = fs::remove_file(stage_dir.join(HOST_DELETE_STAGE_JOURNAL_NAME));
        self.spawn_reaping(move || {
            if let Err(err) = fs::remove_dir_all(&stage_dir) {
                error!(
                    dir = %stage_dir.display(),
                    err = %err,
                    "[traffic] failed to clean up legacy traffic directory"
                );
            }
        });
        true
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
            conn.exec_batch(OPTIMIZE_SQL)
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

    /// Removes the blobs nothing refers to. While a reader holds back [`Self::sync_index`] they
    /// stay for the next call.
    pub(crate) fn gc_blobs(&self) -> Result<(), DbError> {
        if !self.sync_index()? {
            warn!("[traffic] unused blobs left for the next deletion: the index is being read");
            return Ok(());
        }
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

impl StagedTrafficPath {
    /// Whether the tree is one of `in_use` ([`trees_in_use`]).
    fn is_in(&self, in_use: &HashSet<String>) -> bool {
        self.source
            .file_name()
            .is_some_and(|name| in_use.contains(&name.to_string_lossy().to_lowercase()))
    }
}

/// The directories of the store, lowercase, that recorded exchanges read their files from.
fn trees_in_use(db: &SqlitePool) -> Result<HashSet<String>, DbError> {
    db.with_conn(|c| {
        let mut stmt = c.prepare("SELECT DISTINCT path FROM exchanges WHERE path<>''")?;
        let mut rows = stmt.query([])?;
        let mut names = HashSet::new();
        while let Some(r) = rows.next()? {
            let path = normalize_lexically(Path::new(row_string(r, 0)?.trim()));
            if let Some(Component::Normal(name)) = path.components().next() {
                names.insert(name.to_string_lossy().to_lowercase());
            }
        }
        Ok(names)
    })
}

fn reclaim_chunk(conn: &PooledConn, fts: bool, inc_vac: bool, merges: &mut i32) -> Result<bool> {
    let mut progressed = false;
    if fts && *merges > 0 {
        for sql in [
            "INSERT INTO ex_fts(ex_fts, rank) VALUES('merge', ?)",
            "INSERT INTO ex_fts_cred(ex_fts_cred, rank) VALUES('merge', ?)",
            "INSERT INTO ex_fts_body(ex_fts_body, rank) VALUES('merge', ?)",
        ] {
            conn.exec(sql, params![-RECLAIM_MERGE_PAGES])
                .map_err(|source| CleanupError::MergeFullText { source })?;
        }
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
    use std::sync::atomic::Ordering;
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

    #[test]
    fn delete_older_than_keeps_ids_tags_and_newer_rows() {
        let dir = std::env::temp_dir().join(format!(
            "kage-del-older-{}-{}",
            std::process::id(),
            crate::store::unix_now()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open");
        let record_tagged = |url: &str, tag: &str| {
            tr.record_raw(RawExchange {
                method: "GET".into(),
                url: url.into(),
                status: 200,
                tag: tag.into(),
                ..RawExchange::default()
            })
            .expect("record")
        };
        let old = record_tagged("https://a.test/old", "");
        let kept_id = record_tagged("https://a.test/kept", "");
        let kept_tag = record_tagged("https://a.test/tagged", "t7-i1");
        let fresh = record_tagged("https://a.test/fresh", "");
        for (id, ts) in [
            (&old, 100),
            (&kept_id, 100),
            (&kept_tag, 100),
            (&fresh, 1000),
        ] {
            tr.db
                .exec(
                    "UPDATE exchanges SET ts=? WHERE id=?",
                    rusqlite::params![ts, id],
                )
                .expect("set ts");
        }
        let deleted = tr
            .delete_older_than(500, std::slice::from_ref(&kept_id), &["t7-".into()])
            .expect("delete_older_than");
        assert_eq!(deleted, 1);
        for id in [&kept_id, &kept_tag, &fresh] {
            assert!(tr.exchange_exists(id).expect("exists"), "{id}");
        }
        assert!(!tr.exchange_exists(&old).expect("exists"));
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

    /// Exports `a.test` and `b.test` to be deleted; the mark that names the export.
    fn exported(tr: &Traffic) -> i64 {
        let out = tr.dir.join(format!("export-{}", uuid::Uuid::new_v4()));
        let hosts = ["a.test".to_owned(), "b.test".to_owned()];
        tr.export_hosts_to_delete(&hosts, &out).expect("export").1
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
        let mark = exported(&tr);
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
        // An older version reads `upto` as a row id: it must cover nothing.
        assert!(
            journal.contains(&format!(r#""mark":{mark},"upto":0"#)),
            "{journal}"
        );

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
        let mark = exported(&tr);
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
            let mark = exported(&tr);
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
    fn archive_host_delete_keeps_rows_recorded_after_the_export() {
        let (tr, dir) = seeded("arch-mark");
        let mark = exported(&tr);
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
        let mark = exported(&tr);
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

        // An export of an empty store covers nothing.
        let dir = std::env::temp_dir().join(format!(
            "kage-arch-mark-empty-{}-{}",
            std::process::id(),
            crate::store::unix_now()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open");
        let mark = exported(&tr);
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

        let mark = exported(&tr);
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

    /// Records an exchange whose body is spilled to a blob and one stored as a legacy tree, and
    /// brings both into the database file. The background reclaim, which checkpoints too, stays
    /// off.
    fn seeded_with_files(name: &str) -> (Arc<Traffic>, PathBuf, String) {
        let (tr, dir) = seeded(name);
        let big = tr
            .record_raw(RawExchange {
                method: "GET".into(),
                url: "https://a.test/big".into(),
                status: 200,
                response_body: vec![b'b'; 300 << 10],
                ..RawExchange::default()
            })
            .expect("record");
        std::fs::create_dir_all(dir.join("a.test/x")).expect("legacy tree");
        tr.db
            .exec(
                "UPDATE exchanges SET path='a.test/x' WHERE url='https://a.test/0'",
                [],
            )
            .expect("legacy row");
        tr.ftsq.as_ref().expect("index").wait();
        tr.reclaiming.store(true, Ordering::Release);
        tr.db
            .exec("PRAGMA wal_checkpoint(TRUNCATE)", [])
            .expect("checkpoint");
        (tr, dir, big)
    }

    /// The blobs and legacy trees the index refers to when its WAL is lost, as in a power
    /// failure before it is synced, and those of them that are gone.
    fn files_without_wal(tr: &Traffic, dir: &Path) -> (usize, Vec<String>) {
        let copy = dir.join("_index").join("without-wal.sqlite");
        std::fs::copy(dir.join("_index").join("index.sqlite"), &copy).expect("copy index");
        let c = rusqlite::Connection::open(&copy).expect("open copy");
        let named = |sql: &str| -> Vec<String> {
            let mut stmt = c.prepare(sql).expect("prepare");
            let rows = stmt.query_map([], |r| r.get(0)).expect("query");
            rows.collect::<Result<_, _>>().expect("rows")
        };
        let blobs = named("SELECT resp_blob FROM exchange_bodies WHERE resp_blob<>''");
        let trees = named("SELECT path FROM exchanges WHERE path<>''");
        let count = blobs.len() + trees.len();
        let mut gone: Vec<String> = blobs
            .into_iter()
            .filter(|h| tr.open_blob(h).is_err())
            .collect();
        gone.extend(trees.into_iter().filter(|t| !dir.join(t).exists()));
        (count, gone)
    }

    #[test]
    fn files_go_only_after_the_deletion_is_on_disk() {
        type Delete = fn(&Traffic, &str) -> crate::Result<i64>;
        let ways: [(&str, Delete); 5] = [
            ("ids", |tr, big| tr.delete_ids(&[big.to_owned()])),
            ("host", |tr, _| tr.delete_host("a.test")),
            ("hosts", |tr, _| tr.delete_hosts_exact(&["a.test".into()])),
            ("archive", |tr, _| {
                let mark = exported(tr);
                tr.prepare_archive_host_delete(&["a.test".into()], 7, 9, mark)?
                    .finish(tr)
            }),
            ("recovery", |tr, _| {
                let mark = exported(tr);
                drop(tr.prepare_archive_host_delete(&["a.test".into()], 7, 9, mark)?);
                tr.recover_host_delete_stages(Some(|_, _| Ok(true)))?;
                Ok(1)
            }),
        ];
        for (name, delete) in ways {
            let (tr, dir, big) = seeded_with_files(&format!("durable-{name}"));
            assert_eq!(files_without_wal(&tr, &dir), (2, Vec::new()), "{name}");
            assert!(delete(&tr, &big).expect(name) > 0, "{name} deletes");
            for reaper in std::mem::take(&mut *tr.reaping.lock().expect("reaping")) {
                reaper.join().expect("reaper");
            }
            let (_, gone) = files_without_wal(&tr, &dir);
            assert!(
                gone.is_empty(),
                "{name}: rows without their files: {gone:?}"
            );
            tr.close().expect("close");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A reader still on the state before the deletion keeps the checkpoint from finishing:
    /// blobs wait for the next GC, staged trees for the recovery on the next start.
    #[test]
    fn files_stay_while_a_reader_holds_back_the_checkpoint() {
        let hosts = ["a.test".to_owned()];
        for way in ["hosts", "archive", "recovery"] {
            let (tr, dir, big) = seeded_with_files(&format!("durable-reader-{way}"));
            let parts = tr.exchange_parts(&big).expect("parts");
            let blob = parts.resp_blob.expect("spilled");
            // No connection waits for the reader.
            let conns: Vec<_> = (0..8).map(|_| tr.db.conn().expect("connection")).collect();
            for c in &conns {
                c.conn_ref().busy_timeout(Duration::ZERO).expect("timeout");
            }
            drop(conns);
            let reader = tr.db.begin_read().expect("begin");
            let rows: i64 = reader
                .query_row("SELECT COUNT(*) FROM exchanges", [], |r| r.get(0))
                .expect("read");
            assert_eq!(rows, 5);

            let committed = Some(|_, _| Ok(true));
            if way == "hosts" {
                assert_eq!(tr.delete_hosts_exact(&hosts).expect("delete"), 4);
            } else {
                let mark = exported(&tr);
                let staged = tr
                    .prepare_archive_host_delete(&hosts, 7, 9, mark)
                    .expect("prepare");
                if way == "archive" {
                    assert_eq!(staged.finish(&tr).expect("finish"), 4);
                } else {
                    drop(staged);
                    tr.recover_host_delete_stages(committed).expect("recover");
                }
            }
            for reaper in std::mem::take(&mut *tr.reaping.lock().expect("reaping")) {
                reaper.join().expect("reaper");
            }
            assert!(!has_rows(&tr, "a.test"), "{way}: the rows are deleted");
            assert!(tr.open_blob(&blob).is_ok(), "{way}: may still be lost");
            assert_eq!(staging_entries(&dir).len(), 1, "{way}: the tree too");

            drop(reader);
            tr.recover_host_delete_stages(committed).expect("recover");
            assert!(tr.open_blob(&blob).is_err(), "{way}: collected later");
            assert!(staging_entries(&dir).is_empty(), "{way}: reaped later");
            assert!(!dir.join("a.test/x").exists(), "{way}: not restored");
            tr.close().expect("close");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    fn committed(_archive: i64, _task: i64) -> Result<bool, BoxError> {
        Ok(true)
    }

    fn not_committed(_archive: i64, _task: i64) -> Result<bool, BoxError> {
        Ok(false)
    }

    fn urls(tr: &Traffic) -> Vec<String> {
        tr.flush();
        tr.db
            .with_conn(|c| {
                let mut stmt = c.prepare("SELECT url FROM exchanges ORDER BY url")?;
                let rows = stmt.query_map([], |r| r.get(0))?;
                Ok(rows.collect::<Result<_, _>>()?)
            })
            .expect("urls")
    }

    fn prepare(tr: &Traffic, mark: i64) -> super::ArchiveHostDelete {
        tr.prepare_archive_host_delete(&["a.test".into()], 7, 9, mark)
            .expect("prepare")
    }

    /// Frees the highest row id and records an exchange of the archived host under it.
    fn reuse_newest_row_id(tr: &Traffic) {
        let newest = || -> i64 {
            tr.db
                .query_row("SELECT MAX(rowid) FROM exchanges", [], |r| r.get(0))
                .expect("row id")
        };
        let before = newest();
        tr.delete_host("b.test").expect("delete");
        record(tr, "https://a.test/new");
        assert_eq!(newest(), before, "the row id is used again");
    }

    #[test]
    fn archive_host_delete_spares_exchanges_under_reused_row_ids() {
        for step in ["before prepare", "before finish", "before recovery"] {
            let (tr, dir) = seeded("arch-reuse");
            let mark = exported(&tr);
            if step == "before prepare" {
                reuse_newest_row_id(&tr);
            }
            let p = prepare(&tr, mark);
            if step != "before prepare" {
                reuse_newest_row_id(&tr);
            }
            if step == "before recovery" {
                drop(p);
                tr.recover_host_delete_stages(Some(committed))
                    .expect("recover");
            } else {
                assert_eq!(p.finish(&tr).expect("finish"), 3, "{step}");
            }
            assert_eq!(urls(&tr), ["https://a.test/new"], "{step}");
            tr.close().expect("close");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// An older version deletes and records exchanges in between.
    #[test]
    fn a_deletion_another_version_ran_into_takes_only_what_was_exported() {
        let (tr, dir) = seeded("arch-outdated");
        drop(prepare(&tr, exported(&tr)));
        tr.db
            .exec("DELETE FROM exchanges WHERE host='b.test'", [])
            .expect("delete");
        record(&tr, "https://a.test/new");
        tr.recover_host_delete_stages(Some(committed))
            .expect("recover");
        assert_eq!(urls(&tr), ["https://a.test/new"]);
        assert!(staging_entries(&dir).is_empty());
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_journal_without_a_mark_deletes_nothing() {
        for upto in ["", r#","upto":4"#] {
            let (tr, dir) = seeded("arch-old-journal");
            let stage = dir.join("_delete_staging/hosts-old");
            std::fs::create_dir_all(&stage).expect("stage");
            let journal = format!(
                r#"{{"version":1,"archive_id":7,"task_id":9,"hosts":["a.test"],"moves":[]{upto}}}"#
            );
            std::fs::write(stage.join("journal.json"), journal).expect("journal");
            tr.recover_host_delete_stages(Some(committed))
                .expect("recover");
            assert_eq!(count_rows(&tr, "a.test"), 3, "{upto:?}");
            assert!(staging_entries(&dir).is_empty(), "{upto:?}");
            tr.close().expect("close");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn exchanges_restored_from_the_archive_survive_its_journal() {
        let (tr, dir) = seeded("arch-restored");
        let out = dir.join("export-out");
        let hosts = ["a.test".to_owned()];
        let (count, mark) = tr.export_hosts_to_delete(&hosts, &out).expect("export");
        assert_eq!(count, 3);
        drop(prepare(&tr, mark));
        // One is gone and comes back, the others are still there.
        let gone: String = tr
            .db
            .query_row(
                "SELECT id FROM exchanges WHERE url='https://a.test/2'",
                [],
                |r| r.get(0),
            )
            .expect("id");
        tr.delete_ids(&[gone]).expect("delete");
        assert_eq!(tr.import_archive(&out).expect("import"), 1);
        tr.recover_host_delete_stages(Some(committed))
            .expect("recover");
        assert_eq!(count_rows(&tr, "a.test"), 3);
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A stage comes back with the rows of its trees, not without them.
    #[test]
    fn staged_trees_come_back_only_with_their_rows() {
        for (way, rows_deleted) in [
            ("recovery", true),
            ("recovery", false),
            ("abort", true),
            ("abort", false),
        ] {
            let (tr, dir, _) = seeded_with_files("arch-trees");
            // Named like a host, but nothing recorded refers to it.
            std::fs::create_dir_all(dir.join("b.test/notes")).expect("other directory");
            let mark = exported(&tr);
            let hosts = ["a.test".to_owned(), "b.test".to_owned()];
            let p = tr
                .prepare_archive_host_delete(&hosts, 7, 9, mark)
                .expect("prepare");
            assert!(!dir.join("a.test").exists() && !dir.join("b.test").exists());
            if rows_deleted {
                tr.delete_host("a.test").expect("delete");
                record(&tr, "https://a.test/new");
            }
            if way == "abort" {
                p.abort().expect("abort");
            } else {
                drop(p);
            }
            tr.recover_host_delete_stages(Some(not_committed))
                .expect("recover");
            assert_eq!(dir.join("a.test/x").exists(), !rows_deleted, "{way}");
            assert!(dir.join("b.test/notes").exists(), "{way}: not traffic");
            assert!(staging_entries(&dir).is_empty(), "{way}");
            tr.close().expect("close");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

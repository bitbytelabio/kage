//! Hand-written zero-`unsafe` `rusqlite` connection pool: WAL, busy timeout, write
//! serialization and byte-preserving TEXT binding.

use std::fmt;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use rusqlite::types::{Assign, ValueRef};
use rusqlite::{Connection, Error as SqliteErr, ErrorCode, OpenFlags, Params, Row, ToSql};

use crate::store::cleanup::normalize_lexically;

const MIN_POOL_CONNS: usize = 4;
const BUSY_TIMEOUT_MS: u64 = 5000;
/// Waits of [`BUSY_TIMEOUT_MS`] for another process that is writing before a transaction fails.
const BEGIN_TRIES: usize = 6;
/// Prepared statements each connection keeps: more than the write path uses, so ad-hoc read
/// queries do not push its statements out.
const CACHED_STATEMENTS: usize = 64;

/// Error returned by the SQLite pool, with texts kept byte-identical for stored rows and
/// clients.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DbError {
    /// The query matched no row.
    #[error("sql: no rows in result set")]
    NoRows,
    #[error("sql: database is closed")]
    Closed,
    #[error("sql: transaction has already been committed or rolled back")]
    TxDone,
    /// SQLite or `rusqlite` failed.
    #[error("{}", sqlite_message(.0))]
    Sqlite(#[source] SqliteErr),
}

impl From<SqliteErr> for DbError {
    fn from(err: SqliteErr) -> Self {
        match err {
            SqliteErr::QueryReturnedNoRows => Self::NoRows,
            other => Self::Sqlite(other),
        }
    }
}

/// `<errstr>[: <detail>] (<extended code>)[ (SQLITE_BUSY)]` for SQLite failures, the
/// `rusqlite` text otherwise.
fn sqlite_message(err: &SqliteErr) -> impl fmt::Display + '_ {
    fmt::from_fn(move |f| {
        let SqliteErr::SqliteFailure(ffi_err, detail) = err else {
            return fmt::Display::fmt(err, f);
        };
        let primary = ffi_err.extended_code.get() & 0xff;
        let base = sqlite_primary_errstr(ffi_err.code, primary);
        f.write_str(base)?;
        if let Some(msg) = detail
            && !msg.is_empty()
            && msg != base
        {
            write!(f, ": {msg}")?;
        }
        write!(f, " ({})", ffi_err.extended_code)?;
        if primary == 5 {
            f.write_str(" (SQLITE_BUSY)")?;
        }
        Ok(())
    })
}

/// Pure-Rust table matching `sqlite3_errstr(code)` for primary result codes (zero `unsafe`).
fn sqlite_primary_errstr(code: ErrorCode, primary: i32) -> &'static str {
    match code {
        ErrorCode::InternalMalfunction => "internal logic error",
        ErrorCode::PermissionDenied => "access permission denied",
        ErrorCode::OperationAborted => "query aborted",
        ErrorCode::DatabaseBusy => "database is locked",
        ErrorCode::DatabaseLocked => "database table is locked",
        ErrorCode::OutOfMemory => "out of memory",
        ErrorCode::ReadOnly => "attempt to write a readonly database",
        ErrorCode::OperationInterrupted => "interrupted",
        ErrorCode::SystemIoFailure => "disk I/O error",
        ErrorCode::DatabaseCorrupt => "database disk image is malformed",
        ErrorCode::NotFound => "unknown operation",
        ErrorCode::DiskFull => "database or disk is full",
        ErrorCode::CannotOpen => "unable to open database file",
        ErrorCode::FileLockingProtocolFailed => "locking protocol",
        ErrorCode::SchemaChanged => "database schema has changed",
        ErrorCode::TooBig => "string or blob too big",
        ErrorCode::ConstraintViolation => "constraint failed",
        ErrorCode::TypeMismatch => "datatype mismatch",
        ErrorCode::ApiMisuse => "bad parameter or other API misuse",
        ErrorCode::NoLargeFileSupport => "large file support is disabled",
        ErrorCode::AuthorizationForStatementDenied => "authorization denied",
        ErrorCode::ParameterOutOfRange => "column index out of range",
        ErrorCode::NotADatabase => "file is not a database",
        _ => match primary {
            1 => "SQL logic error",
            2 => "internal logic error",
            5 => "database is locked",
            6 => "database table is locked",
            19 => "constraint failed",
            _ => "sqlite error",
        },
    }
}

/// Binds arbitrary bytes directly as SQLite `TEXT` without requiring UTF-8 validity.
#[derive(Debug, Clone, Copy)]
pub struct TextBytes<'a>(pub &'a [u8]);

impl ToSql for TextBytes<'_> {
    fn to_sql(&self, a: Assign<'_>) -> rusqlite::Result<()> {
        ValueRef::Text(self.0).to_sql(a)
    }
}

/// The bytes of a `TEXT` or `BLOB` column, as long as the row stands.
pub(crate) fn column_text<'r>(row: &'r Row<'_>, idx: usize) -> rusqlite::Result<&'r [u8]> {
    match row.get_ref(idx)? {
        ValueRef::Blob(b) | ValueRef::Text(b) => Ok(b),
        _ => Ok(&[]),
    }
}

/// Lenient byte extraction from a SQLite column (`BLOB` or `TEXT`, empty on `NULL`).
pub(crate) fn row_bytes(row: &Row<'_>, idx: usize) -> rusqlite::Result<Vec<u8>> {
    match row.get_ref(idx)? {
        ValueRef::Null => Ok(Vec::new()),
        ValueRef::Blob(b) | ValueRef::Text(b) => Ok(b.to_vec()),
        ValueRef::Integer(i) => Ok(i.to_string().into_bytes()),
        ValueRef::Real(f) => Ok(f.to_string().into_bytes()),
    }
}

/// Lenient optional byte extraction (`None` only on `NULL`, `Some(vec![])` on empty `BLOB`).
pub(crate) fn row_opt_bytes(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<Vec<u8>>> {
    match row.get_ref(idx)? {
        ValueRef::Null => Ok(None),
        ValueRef::Blob(b) | ValueRef::Text(b) => Ok(Some(b.to_vec())),
        ValueRef::Integer(i) => Ok(Some(i.to_string().into_bytes())),
        ValueRef::Real(f) => Ok(Some(f.to_string().into_bytes())),
    }
}

/// Lenient UTF-8 string extraction from a SQLite column (`""` on `NULL`, lossy on invalid bytes).
pub(crate) fn row_string(row: &Row<'_>, idx: usize) -> rusqlite::Result<String> {
    let b = row_bytes(row, idx)?;
    Ok(String::from_utf8_lossy(&b).into_owned())
}

/// Lenient optional string extraction (`None` on `NULL`).
pub(crate) fn row_opt_string(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<String>> {
    match row_opt_bytes(row, idx)? {
        None => Ok(None),
        Some(b) => Ok(Some(String::from_utf8_lossy(&b).into_owned())),
    }
}

/// Executes a parameterized SQL statement and drains every resulting row
/// (required for `PRAGMA incremental_vacuum`, etc., which
/// has `column_count() == 0` yet yields `SQLITE_ROW` once per reclaimed page). The statement
/// stays prepared for the next call.
pub(crate) fn exec_drain<P: Params>(
    conn: &Connection,
    sql: &str,
    params: P,
) -> Result<usize, DbError> {
    let mut stmt = conn.prepare_cached(sql)?;
    let is_pragma = sql
        .trim_start()
        .as_bytes()
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"PRAGMA"));
    if stmt.column_count() > 0 || is_pragma {
        let mut rows = stmt.query(params)?;
        while rows.next()?.is_some() {}
        Ok(0)
    } else {
        Ok(stmt.execute(params)?)
    }
}

/// The one row of a query whose statement stays prepared for the next call.
fn query_row_cached<T, P: Params>(
    conn: &Connection,
    sql: &str,
    params: P,
    f: impl FnOnce(&Row<'_>) -> rusqlite::Result<T>,
) -> Result<T, DbError> {
    Ok(conn.prepare_cached(sql)?.query_row(params, f)?)
}

/// Executes a multi-statement SQL script, stepping and draining every statement.
pub(crate) fn exec_batch_drain(conn: &Connection, sql: &str) -> Result<(), DbError> {
    conn.execute_batch(sql)?;
    Ok(())
}

struct PoolInner {
    dsn: String,
    idle: Vec<Connection>,
    closed: bool,
}

/// Thread-safe, grow-on-demand SQLite connection pool (`database/sql`-style).
///
/// Always keeps at least `MIN_POOL_CONNS` reusable connections and opens additional
/// connections on demand so nested queries (`archive.rs`), pinned connections (`init_index`,
/// `reclaim`), and open transactions (`HostDeleteStage`) never deadlock.
#[derive(Clone)]
pub struct SqlitePool {
    inner: Arc<(Mutex<PoolInner>, Condvar)>,
}

impl fmt::Debug for SqlitePool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqlitePool").finish()
    }
}

impl SqlitePool {
    /// Opens a pooled SQLite database at `path`.
    pub fn open(path: &Path) -> Result<Self, DbError> {
        // Open the normalized bare filesystem path directly (without SQLITE_OPEN_URI / `file:`)
        // so paths containing `?` or `#` always work and per-connection pragmas always apply.
        let dsn = normalize_lexically(path).to_string_lossy().into_owned();

        let mut idle = Vec::with_capacity(MIN_POOL_CONNS);
        // Open one connection eagerly to surface path/permission errors immediately.
        let first = open_one(&dsn)?;
        idle.push(first);

        Ok(Self {
            inner: Arc::new((
                Mutex::new(PoolInner {
                    dsn,
                    idle,
                    closed: false,
                }),
                Condvar::new(),
            )),
        })
    }

    /// Acquires an exclusive connection from the pool (or opens a new one on demand).
    pub fn conn(&self) -> Result<PooledConn, DbError> {
        let (lock, _) = &*self.inner;
        let dsn = {
            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            if g.closed {
                return Err(DbError::Closed);
            }
            if let Some(conn) = g.idle.pop() {
                return Ok(PooledConn {
                    pool: self.clone(),
                    conn: Some(conn),
                });
            }
            g.dsn.clone()
        };
        let conn = open_one(&dsn)?;
        Ok(PooledConn {
            pool: self.clone(),
            conn: Some(conn),
        })
    }

    /// Begins a transaction that writes, once no other one does. It takes the database's write
    /// lock at once: SQLite refuses it without waiting to a transaction that has read before
    /// another process wrote.
    pub fn begin(&self) -> Result<TxGuard, DbError> {
        self.begin_on(self.conn()?, false)
    }

    fn begin_on(&self, conn: PooledConn, temp_in_memory: bool) -> Result<TxGuard, DbError> {
        // Its drop also puts the connection back as it was when `BEGIN` fails.
        let mut tx = TxGuard {
            conn: Some(conn),
            finished: true,
            temp_in_memory,
        };
        for left in (0..BEGIN_TRIES).rev() {
            match tx.conn_ref().execute_batch("BEGIN IMMEDIATE") {
                Err(e) if left > 0 && e.sqlite_error_code() == Some(ErrorCode::DatabaseBusy) => {}
                res => {
                    res?;
                    break;
                }
            }
        }
        tx.finished = false;
        Ok(tx)
    }

    /// Begins a transaction like [`Self::begin`] does, for many small parts with a savepoint each.
    /// SQLite copies every page a part changes to be able to undo it. Here the copies stay in
    /// memory until the savepoint is released instead of going to a temp file.
    pub(crate) fn begin_parts(&self) -> Result<TxGuard, DbError> {
        // Not for the other transactions, which may change or sort any amount.
        let conn = self.conn()?;
        conn.exec_batch("PRAGMA temp_store=MEMORY")?;
        self.begin_on(conn, true)
    }

    /// Begins a transaction that only reads: everything as of its first statement.
    pub fn begin_read(&self) -> Result<TxGuard, DbError> {
        let conn = self.conn()?;
        conn.conn_ref().execute_batch("BEGIN")?;
        Ok(TxGuard {
            conn: Some(conn),
            finished: false,
            temp_in_memory: false,
        })
    }

    /// Runs a closure with a checked-out connection.
    pub fn with_conn<T>(
        &self,
        f: impl FnOnce(&Connection) -> Result<T, DbError>,
    ) -> Result<T, DbError> {
        let c = self.conn()?;
        f(c.conn_ref())
    }

    /// Convenience: execute a statement draining any returned rows.
    pub fn exec<P: Params>(&self, sql: &str, params: P) -> Result<usize, DbError> {
        self.with_conn(|c| exec_drain(c, sql, params))
    }

    /// Convenience: query a single row.
    pub fn query_row<T, P: Params>(
        &self,
        sql: &str,
        params: P,
        f: impl FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<T, DbError> {
        self.with_conn(|c| query_row_cached(c, sql, params, f))
    }

    /// Marks the pool closed and drops all idle connections.
    pub fn close(&self) {
        let (lock, cvar) = &*self.inner;
        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
        g.closed = true;
        g.idle.clear();
        cvar.notify_all();
    }

    fn return_conn(&self, conn: Connection) {
        let (lock, _) = &*self.inner;
        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
        if g.closed || g.idle.len() >= 16 {
            drop(conn);
        } else {
            g.idle.push(conn);
        }
    }
}

fn open_one(dsn: &str) -> Result<Connection, DbError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(dsn, flags)?;
    conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))?;
    conn.set_prepared_statement_cache_capacity(CACHED_STATEMENTS);
    // NORMAL syncs the WAL at checkpoints, not on every commit: a power failure can lose the last
    // commits but never corrupts the database.
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")?;
    Ok(conn)
}

/// Checked-out connection that returns itself to [`SqlitePool`] on drop.
pub struct PooledConn {
    pool: SqlitePool,
    conn: Option<Connection>,
}

impl PooledConn {
    pub fn conn_ref(&self) -> &Connection {
        // INFALLIBLE: `conn` is always `Some` until `Drop`.
        self.conn.as_ref().expect("pooled connection taken")
    }

    pub fn exec<P: Params>(&self, sql: &str, params: P) -> Result<usize, DbError> {
        exec_drain(self.conn_ref(), sql, params)
    }

    pub fn exec_batch(&self, sql: &str) -> Result<(), DbError> {
        exec_batch_drain(self.conn_ref(), sql)
    }

    pub fn query_row<T, P: Params>(
        &self,
        sql: &str,
        params: P,
        f: impl FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<T, DbError> {
        query_row_cached(self.conn_ref(), sql, params, f)
    }
    /// Drops the underlying connection without returning it to the pool (used when a
    /// transaction rollback fails and the connection may still have dirty state).
    pub fn discard(mut self) {
        let _ = self.conn.take();
    }
}

impl Drop for PooledConn {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            self.pool.return_conn(conn);
        }
    }
}

/// Explicit SQLite transaction guard (`ROLLBACK` on drop unless committed).
pub struct TxGuard {
    conn: Option<PooledConn>,
    finished: bool,
    /// The connection was set to keep temp files in memory by [`SqlitePool::begin_parts`].
    temp_in_memory: bool,
}

impl TxGuard {
    pub fn conn_ref(&self) -> &Connection {
        // INFALLIBLE: `conn` is always `Some` until `Drop`.
        self.conn.as_ref().expect("tx connection taken").conn_ref()
    }

    pub fn exec<P: Params>(&self, sql: &str, params: P) -> Result<usize, DbError> {
        exec_drain(self.conn_ref(), sql, params)
    }

    pub fn query_row<T, P: Params>(
        &self,
        sql: &str,
        params: P,
        f: impl FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<T, DbError> {
        query_row_cached(self.conn_ref(), sql, params, f)
    }

    pub fn last_insert_rowid(&self) -> i64 {
        self.conn_ref().last_insert_rowid()
    }

    pub fn commit(&mut self) -> Result<(), DbError> {
        if self.finished {
            return Err(DbError::TxDone);
        }
        let res = self
            .conn_ref()
            .execute_batch("COMMIT")
            .map_err(DbError::from);
        if res.is_ok() {
            self.finished = true;
            return Ok(());
        }
        // P1-6: COMMIT failed — explicitly roll back before returning the connection to the pool;
        // if ROLLBACK also fails, discard the dirty connection so it cannot poison the pool.
        let rb_err = self.conn_ref().execute_batch("ROLLBACK").is_err();
        self.finished = true;
        if rb_err && let Some(c) = self.conn.take() {
            c.discard();
        }
        res
    }

    pub fn rollback(&mut self) -> Result<(), DbError> {
        if self.finished {
            return Ok(());
        }
        let res = self
            .conn_ref()
            .execute_batch("ROLLBACK")
            .map_err(DbError::from);
        self.finished = true;
        if res.is_err()
            && let Some(c) = self.conn.take()
        {
            c.discard();
        }
        res
    }
}

impl Drop for TxGuard {
    fn drop(&mut self) {
        let Some(c) = self.conn.take() else {
            return;
        };
        let clean = self.finished || c.conn_ref().execute_batch("ROLLBACK").is_ok();
        // The next user of the connection gets it as it was.
        if !clean || self.temp_in_memory && c.exec_batch("PRAGMA temp_store=DEFAULT").is_err() {
            c.discard();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The next user of the connection may sort more than fits in memory.
    #[test]
    fn a_connection_uses_temp_files_again_after_a_transaction_in_parts() {
        let dir = std::env::temp_dir().join(format!("kage-pool-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("dir");
        let pool = SqlitePool::open(&dir.join("pool.sqlite")).expect("open");
        let sql = "PRAGMA temp_store";
        for commit in [true, false] {
            let mut tx = pool.begin_parts().expect("begin");
            let inside: i64 = tx.query_row(sql, [], |r| r.get(0)).expect("inside");
            if commit {
                tx.commit().expect("commit");
            }
            drop(tx);
            let after: i64 = pool.query_row(sql, [], |r| r.get(0)).expect("after");
            assert_eq!((inside, after), (2, 0), "commit: {commit}");
        }
        pool.close();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

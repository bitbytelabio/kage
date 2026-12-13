//! The SQLite vault: `<data>/_vault/vault.sqlite` (0600 in a 0700 directory), one writer.

use std::fs;
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::otp::{self, Algorithm};
use crate::otpauth::{OtpKind, OtpSpec};
use crate::seal::{SealError, SealKey};

const SCHEMA: &str = r"
CREATE TABLE IF NOT EXISTS accounts (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  name            TEXT NOT NULL UNIQUE,
  target          TEXT NOT NULL DEFAULT '',
  username        TEXT NOT NULL DEFAULT '',
  email           TEXT NOT NULL DEFAULT '',
  display_name    TEXT NOT NULL DEFAULT '',
  role            TEXT NOT NULL DEFAULT '',
  tenant          TEXT NOT NULL DEFAULT '',
  status          TEXT NOT NULL DEFAULT 'active',
  mailbox         TEXT NOT NULL DEFAULT '',
  browser_profile TEXT NOT NULL DEFAULT '',
  persona         TEXT NOT NULL DEFAULT '',
  source          TEXT NOT NULL DEFAULT 'user',
  notes           TEXT NOT NULL DEFAULT '',
  tags            TEXT NOT NULL DEFAULT '[]',
  created         INTEGER NOT NULL,
  updated         INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS secrets (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id    INTEGER NOT NULL DEFAULT 0,      -- 0 = not tied to an account
  kind          TEXT NOT NULL,
  label         TEXT NOT NULL,
  value         BLOB NOT NULL,
  meta          TEXT NOT NULL DEFAULT '{}',
  created       INTEGER NOT NULL,
  updated       INTEGER NOT NULL,
  last_revealed INTEGER,
  UNIQUE (account_id, kind, label)
);
CREATE TABLE IF NOT EXISTS otp (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id INTEGER NOT NULL,
  label      TEXT NOT NULL DEFAULT 'default',
  kind       TEXT NOT NULL,
  secret     BLOB NOT NULL,
  algorithm  TEXT NOT NULL DEFAULT 'SHA1',
  digits     INTEGER NOT NULL DEFAULT 6,
  period     INTEGER NOT NULL DEFAULT 30,
  t0         INTEGER NOT NULL DEFAULT 0,
  counter    INTEGER NOT NULL DEFAULT 0,
  issuer     TEXT NOT NULL DEFAULT '',
  UNIQUE (account_id, label)
);
CREATE TABLE IF NOT EXISTS passkeys (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id        INTEGER NOT NULL,
  rp_id             TEXT NOT NULL,
  credential_id     BLOB NOT NULL UNIQUE,
  user_handle       BLOB NOT NULL,
  user_name         TEXT NOT NULL DEFAULT '',
  alg               INTEGER NOT NULL,
  private_key_pkcs8 BLOB NOT NULL,
  public_key_cose   BLOB NOT NULL,
  sign_count        INTEGER,                    -- NULL = no counter
  aaguid            BLOB NOT NULL,
  be                INTEGER NOT NULL DEFAULT 0,
  bs                INTEGER NOT NULL DEFAULT 0,
  discoverable      INTEGER NOT NULL DEFAULT 1,
  large_blob        BLOB,
  origin            TEXT NOT NULL DEFAULT 'vault',
  created           INTEGER NOT NULL,
  last_used         INTEGER
);
CREATE TABLE IF NOT EXISTS vault_audit (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  ts       INTEGER NOT NULL,
  session  TEXT NOT NULL DEFAULT '',
  action   TEXT NOT NULL,
  object   TEXT NOT NULL,
  revealed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS vault_meta (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);
";

/// Schema version recorded in `vault_meta`.
pub const SCHEMA_VERSION: &str = "1";

/// Sealed columns: `(table, column)`; the AAD of a value is `"<table>.<column>"`.
const SEALED_COLUMNS: &[(&str, &str)] = &[
    ("secrets", "value"),
    ("otp", "secret"),
    ("passkeys", "private_key_pkcs8"),
];

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Vault failures.
#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("{0} not found")]
    NotFound(String),
    #[error("{0} already exists")]
    Exists(String),
    #[error("{0}")]
    Invalid(String),
    #[error(
        "the vault is sealed and its key is unavailable (set KAGE_VAULT_KEY or restore _vault/vault.key)"
    )]
    Sealed,
    #[error(transparent)]
    Db(#[from] rusqlite::Error),
    #[error(transparent)]
    Seal(#[from] SealError),
    #[error(transparent)]
    Io(#[from] io::Error),
}

pub type Result<T, E = VaultError> = std::result::Result<T, E>;

/// A test identity.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub name: String,
    pub target: String,
    pub username: String,
    pub email: String,
    pub display_name: String,
    pub role: String,
    pub tenant: String,
    pub status: String,
    pub mailbox: String,
    pub browser_profile: String,
    pub persona: String,
    pub source: String,
    pub notes: String,
    pub tags: Vec<String>,
    pub created: i64,
    pub updated: i64,
}

/// Fields to change; `None` keeps a field.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AccountPatch {
    pub target: Option<String>,
    pub username: Option<String>,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub role: Option<String>,
    pub tenant: Option<String>,
    pub status: Option<String>,
    pub mailbox: Option<String>,
    pub browser_profile: Option<String>,
    pub persona: Option<String>,
    pub notes: Option<String>,
    pub tags: Option<Vec<String>>,
}

/// Account list filter.
#[derive(Debug, Clone, Default)]
pub struct AccountFilter {
    pub tenant: Option<String>,
    pub role: Option<String>,
    pub target: Option<String>,
}

/// A stored secret without its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecretInfo {
    pub id: i64,
    pub account: Option<String>,
    pub kind: String,
    pub label: String,
    /// `‹kind len=N sha256:xxxxxx›`.
    pub masked: String,
    pub meta: Value,
    pub created: i64,
    pub updated: i64,
    pub last_revealed: Option<i64>,
}

/// Kind of the values scripts derived from secrets and sent (kept only so output masks them):
/// never listed, read, revealed or filled in, only masked (without length or digest).
pub const DERIVED_KIND: &str = "derived";

/// Secret kinds (free-form values are accepted as `other`-like labels).
pub const SECRET_KINDS: &[&str] = &[
    "password",
    "token",
    "cookie",
    "api_key",
    "recovery_code",
    "private_key",
    "tool",
    "other",
];

/// A stored passkey: every field the authenticator keeps, all writable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyRecord {
    pub id: i64,
    pub account: String,
    pub rp_id: String,
    #[serde(with = "b64u")]
    pub credential_id: Vec<u8>,
    #[serde(with = "b64u")]
    pub user_handle: Vec<u8>,
    pub user_name: String,
    /// COSE algorithm: -7 ES256, -8 EdDSA, -257 RS256.
    pub alg: i64,
    #[serde(skip_serializing, default)]
    pub private_key_pkcs8: Vec<u8>,
    #[serde(with = "b64u")]
    pub public_key_cose: Vec<u8>,
    /// `None`: the authenticator keeps no counter (always 0).
    pub sign_count: Option<u32>,
    #[serde(with = "b64u")]
    pub aaguid: Vec<u8>,
    pub be: bool,
    pub bs: bool,
    pub discoverable: bool,
    #[serde(with = "b64u_opt")]
    pub large_blob: Option<Vec<u8>>,
    /// `vault`, `browser` or `import`.
    pub origin: String,
    pub created: i64,
    pub last_used: Option<i64>,
}

mod b64u {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&URL_SAFE_NO_PAD.encode(b))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        URL_SAFE_NO_PAD
            .decode(s.trim_end_matches('='))
            .map_err(serde::de::Error::custom)
    }
}

mod b64u_opt {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(b: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match b {
            Some(b) => s.serialize_some(&URL_SAFE_NO_PAD.encode(b)),
            None => s.serialize_none(),
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|s| {
                URL_SAFE_NO_PAD
                    .decode(s.trim_end_matches('='))
                    .map_err(serde::de::Error::custom)
            })
            .transpose()
    }
}

/// One audit row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditRow {
    pub ts: i64,
    pub session: String,
    pub action: String,
    pub object: String,
    pub revealed: bool,
}

/// Seal state and counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VaultStatus {
    pub path: PathBuf,
    pub sealed: bool,
    pub key_loaded: bool,
    pub accounts: i64,
    pub secrets: i64,
    pub otp: i64,
    pub passkeys: i64,
    pub schema: String,
}

/// The masked display form of a secret.
pub fn mask(kind: &str, value: &[u8]) -> String {
    kage_view::mask_secret(kind, value)
}

/// A random password of `len` characters (letters, digits, symbols; at least one of each
/// class when `len >= 4`).
pub fn gen_password(len: usize) -> Result<String> {
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const DIGIT: &[u8] = b"23456789";
    const SYM: &[u8] = b"!#%+-=?@_";
    let len = len.clamp(4, 256);
    let all: Vec<u8> = [LOWER, UPPER, DIGIT, SYM].concat();
    let mut out = Vec::with_capacity(len);
    for class in [LOWER, UPPER, DIGIT, SYM] {
        out.push(class[rand_below(class.len())?]);
    }
    while out.len() < len {
        out.push(all[rand_below(all.len())?]);
    }
    // Fisher–Yates: the four class characters end up anywhere.
    for i in (1..len).rev() {
        out.swap(i, rand_below(i + 1)?);
    }
    Ok(String::from_utf8(out).expect("ASCII alphabet"))
}

/// A uniform index in `0..n` (`1 <= n <= 2^32`): rejection sampling, so no index is favoured.
fn rand_below(n: usize) -> Result<usize> {
    let n = u64::try_from(n).expect("usize fits u64");
    let zone = (1u64 << 32) / n * n;
    loop {
        let r =
            u64::from(getrandom::u32().map_err(|e| VaultError::Invalid(format!("random: {e}")))?);
        if r < zone {
            return Ok(usize::try_from(r % n).expect("below n"));
        }
    }
}

/// Random bytes.
pub fn random_bytes(n: usize) -> Result<Vec<u8>> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).map_err(|e| VaultError::Invalid(format!("random: {e}")))?;
    Ok(b)
}

/// Writes `vault.key` (0600) durably and without clobbering one: the key goes to a fresh
/// temporary file that is synced, then hard-linked into place (failing if a key exists).
fn write_key_file(dir: &Path, hex: &str) -> Result<PathBuf> {
    let tmp = dir.join("vault.key.tmp");
    let path = dir.join("vault.key");
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    io::Write::write_all(&mut f, hex.as_bytes())?;
    f.sync_all()?;
    drop(f);
    let linked = fs::hard_link(&tmp, &path);
    fs::remove_file(&tmp)?;
    linked?;
    fs::File::open(dir)?.sync_all()?;
    Ok(path)
}

/// The vault.
pub struct Vault {
    db: Mutex<Connection>,
    dir: PathBuf,
    key: Mutex<Option<SealKey>>,
    /// Bumped on every write that can change the mask table.
    mask_gen: std::sync::atomic::AtomicU64,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

fn account_of(r: &Row<'_>) -> rusqlite::Result<Account> {
    let tags: String = r.get(13)?;
    Ok(Account {
        name: r.get(0)?,
        target: r.get(1)?,
        username: r.get(2)?,
        email: r.get(3)?,
        display_name: r.get(4)?,
        role: r.get(5)?,
        tenant: r.get(6)?,
        status: r.get(7)?,
        mailbox: r.get(8)?,
        browser_profile: r.get(9)?,
        persona: r.get(10)?,
        source: r.get(11)?,
        notes: r.get(12)?,
        tags: serde_json::from_str(&tags).unwrap_or_default(),
        created: r.get(14)?,
        updated: r.get(15)?,
    })
}

const ACCOUNT_COLS: &str = "name,target,username,email,display_name,role,tenant,status,mailbox,browser_profile,persona,source,notes,tags,created,updated";

impl Vault {
    /// Opens (creating) the vault in `dir` (`<data>/_vault`). The sealing key, when the vault
    /// is sealed, comes from `KAGE_VAULT_KEY`, else `<dir>/vault.key`.
    pub fn open(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        let path = dir.join("vault.sqlite");
        let conn = Connection::open(&path)?;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON;",
        )?;
        conn.execute_batch(SCHEMA)?;
        conn.execute(
            "INSERT OR IGNORE INTO vault_meta(k,v) VALUES('schema',?)",
            params![SCHEMA_VERSION],
        )?;
        let v = Self {
            db: Mutex::new(conn),
            dir: dir.to_path_buf(),
            key: Mutex::new(None),
            mask_gen: std::sync::atomic::AtomicU64::new(0),
        };
        if let Some(k) = v.find_key()? {
            *v.key.lock().unwrap_or_else(|e| e.into_inner()) = Some(k);
        }
        Ok(v)
    }

    fn find_key(&self) -> Result<Option<SealKey>> {
        if let Ok(k) = std::env::var("KAGE_VAULT_KEY")
            && !k.trim().is_empty()
        {
            return Ok(Some(SealKey::parse(&k)?));
        }
        match fs::read_to_string(self.dir.join("vault.key")) {
            Ok(s) => Ok(Some(SealKey::parse(&s)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn db(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn sealing(&self, c: &Connection) -> Result<bool> {
        Ok(
            c.query_row("SELECT v FROM vault_meta WHERE k='seal'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .is_some_and(|v| v == "aes256gcm"),
        )
    }

    /// The stored form of `plain` for column `aad`.
    fn put(&self, c: &Connection, aad: &str, plain: &[u8]) -> Result<Vec<u8>> {
        if !self.sealing(c)? {
            return Ok(plain.to_vec());
        }
        let k = self.key.lock().unwrap_or_else(|e| e.into_inner());
        let k = k.as_ref().ok_or(VaultError::Sealed)?;
        Ok(k.seal(aad, plain)?.into_bytes())
    }

    /// The plaintext of a stored value. The vault's mode decides, not the value's look: in an
    /// unsealed vault a value starting `enc:v1:` is plaintext; in a sealed one a value that is
    /// not sealed is refused ([`SealError::Malformed`]), never served as is.
    fn get(&self, sealed: bool, aad: &str, stored: &[u8]) -> Result<Vec<u8>> {
        if !sealed {
            return Ok(stored.to_vec());
        }
        let k = self.key.lock().unwrap_or_else(|e| e.into_inner());
        let k = k.as_ref().ok_or(VaultError::Sealed)?;
        Ok(k.open(
            aad,
            std::str::from_utf8(stored).map_err(|_| SealError::Malformed)?,
        )?)
    }

    fn account_id(c: &Connection, name: &str) -> Result<i64> {
        c.query_row("SELECT id FROM accounts WHERE name=?", params![name], |r| {
            r.get(0)
        })
        .optional()?
        .ok_or_else(|| VaultError::NotFound(format!("account {name}")))
    }

    // ---- accounts ----

    /// Creates an account (`source`: `user`, `agent` or `import:<from>`).
    pub fn account_new(&self, a: &Account) -> Result<Account> {
        let name = a.name.trim();
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
        {
            return Err(VaultError::Invalid(
                "account name: letters, digits, - _ . @".to_owned(),
            ));
        }
        let c = self.db();
        if Self::account_id(&c, name).is_ok() {
            return Err(VaultError::Exists(format!("account {name}")));
        }
        let t = now();
        c.execute(
            &format!(
                "INSERT INTO accounts({ACCOUNT_COLS}) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
            ),
            params![
                name,
                a.target,
                a.username,
                a.email,
                a.display_name,
                a.role,
                a.tenant,
                if a.status.is_empty() {
                    "active"
                } else {
                    &a.status
                },
                a.mailbox,
                a.browser_profile,
                a.persona,
                if a.source.is_empty() {
                    "user"
                } else {
                    &a.source
                },
                a.notes,
                serde_json::to_string(&a.tags).unwrap_or_else(|_| "[]".to_owned()),
                t,
                t
            ],
        )?;
        drop(c);
        self.account_get(name)
    }

    pub fn account_get(&self, name: &str) -> Result<Account> {
        self.db()
            .query_row(
                &format!("SELECT {ACCOUNT_COLS} FROM accounts WHERE name=?"),
                params![name],
                account_of,
            )
            .optional()?
            .ok_or_else(|| VaultError::NotFound(format!("account {name}")))
    }

    pub fn account_ls(&self, f: &AccountFilter) -> Result<Vec<Account>> {
        let c = self.db();
        let mut stmt = c.prepare(&format!(
            "SELECT {ACCOUNT_COLS} FROM accounts WHERE (?1 IS NULL OR tenant=?1) AND (?2 IS NULL OR role=?2) AND (?3 IS NULL OR target LIKE '%'||?3||'%') ORDER BY name"
        ))?;
        let rows = stmt.query_map(params![f.tenant, f.role, f.target], account_of)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn account_set(&self, name: &str, p: &AccountPatch) -> Result<Account> {
        let mut a = self.account_get(name)?;
        macro_rules! apply {
            ($($f:ident),*) => {$( if let Some(v) = &p.$f { a.$f = v.clone(); } )*};
        }
        apply!(
            target,
            username,
            email,
            display_name,
            role,
            tenant,
            status,
            mailbox,
            browser_profile,
            persona,
            notes,
            tags
        );
        self.db().execute(
            "UPDATE accounts SET target=?,username=?,email=?,display_name=?,role=?,tenant=?,status=?,mailbox=?,browser_profile=?,persona=?,notes=?,tags=?,updated=? WHERE name=?",
            params![
                a.target,
                a.username,
                a.email,
                a.display_name,
                a.role,
                a.tenant,
                a.status,
                a.mailbox,
                a.browser_profile,
                a.persona,
                a.notes,
                serde_json::to_string(&a.tags).unwrap_or_else(|_| "[]".to_owned()),
                now(),
                name
            ],
        )?;
        self.account_get(name)
    }

    /// Deletes an account with its secrets, OTP seeds and passkeys.
    pub fn account_rm(&self, name: &str) -> Result<()> {
        let c = self.db();
        let id = Self::account_id(&c, name)?;
        for t in ["secrets", "otp", "passkeys"] {
            c.execute(&format!("DELETE FROM {t} WHERE account_id=?"), params![id])?;
        }
        c.execute("DELETE FROM accounts WHERE id=?", params![id])?;
        self.bump();
        Ok(())
    }

    /// Changes whenever a secret value may have changed (callers cache [`Self::mask_table`]).
    pub fn mask_generation(&self) -> u64 {
        self.mask_gen.load(std::sync::atomic::Ordering::Acquire)
    }

    fn bump(&self) {
        self.mask_gen
            .fetch_add(1, std::sync::atomic::Ordering::Release);
    }

    // ---- secrets ----

    /// Stores (or replaces) a secret; `account` `None` is a vault-wide secret (tool keys).
    pub fn secret_set(
        &self,
        account: Option<&str>,
        kind: &str,
        label: &str,
        value: &[u8],
        meta: &Value,
    ) -> Result<SecretInfo> {
        if label.trim().is_empty() {
            return Err(VaultError::Invalid("secret label is empty".to_owned()));
        }
        // Derived values are only written by `derived_put` (and never listed or read back).
        if kind == DERIVED_KIND {
            return Err(VaultError::Invalid(format!(
                "secret kind {DERIVED_KIND:?} is reserved"
            )));
        }
        let c = self.db();
        let aid = match account {
            Some(a) => Self::account_id(&c, a)?,
            None => 0,
        };
        // The row as written: a concurrent writer of the same label cannot swap it.
        let (id, created, updated, last_revealed) =
            self.secret_put(&c, aid, kind, label, value, meta)?;
        drop(c);
        Ok(SecretInfo {
            id,
            account: account.map(str::to_owned),
            kind: kind.to_owned(),
            label: label.to_owned(),
            masked: mask(kind, value),
            meta: meta.clone(),
            created,
            updated,
            last_revealed,
        })
    }

    /// Keeps `value`, derived from a secret, as a [`DERIVED_KIND`] secret labelled `label` so
    /// output masks it; `false` (nothing written) when `max` are kept already.
    pub fn derived_put(&self, label: &str, value: &[u8], max: usize) -> Result<bool> {
        let c = self.db();
        let held: i64 = c.query_row(
            "SELECT COUNT(*) FROM secrets WHERE account_id=0 AND kind='derived'",
            [],
            |r| r.get(0),
        )?;
        if usize::try_from(held).unwrap_or(usize::MAX) >= max {
            return Ok(false);
        }
        self.secret_put(&c, 0, DERIVED_KIND, label, value, &Value::Null)?;
        Ok(true)
    }

    /// Forgets every [`DERIVED_KIND`] value; returns how many.
    pub fn derived_clear(&self) -> Result<usize> {
        let n = self.db().execute(
            "DELETE FROM secrets WHERE account_id=0 AND kind='derived'",
            [],
        )?;
        self.bump();
        Ok(n)
    }

    /// Inserts or replaces one secret row (sealed when the vault is); returns its `id`,
    /// `created`, `updated` and `last_revealed`.
    fn secret_put(
        &self,
        c: &Connection,
        aid: i64,
        kind: &str,
        label: &str,
        value: &[u8],
        meta: &Value,
    ) -> Result<(i64, i64, i64, Option<i64>)> {
        let stored = self.put(c, "secrets.value", value)?;
        let t = now();
        let row = c.query_row(
            "INSERT INTO secrets(account_id,kind,label,value,meta,created,updated) VALUES(?,?,?,?,?,?,?)
             ON CONFLICT(account_id,kind,label) DO UPDATE SET value=excluded.value, meta=excluded.meta, updated=excluded.updated
             RETURNING id,created,updated,last_revealed",
            params![aid, kind, label, stored, meta.to_string(), t, t],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        self.bump();
        Ok(row)
    }

    fn secret_row(
        &self,
        account: Option<&str>,
        kind: Option<&str>,
        label: &str,
    ) -> Result<(SecretInfo, Vec<u8>)> {
        let c = self.db();
        let aid = match account {
            Some(a) => Self::account_id(&c, a)?,
            None => 0,
        };
        let row = c
            .query_row(
                "SELECT id,kind,label,value,meta,created,updated,last_revealed FROM secrets WHERE account_id=? AND label=? AND (?3 IS NULL OR kind=?3) AND kind<>'derived' ORDER BY id LIMIT 1",
                params![aid, label, kind],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, Option<i64>>(7)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| VaultError::NotFound(format!("secret {}{label}", account.map(|a| format!("{a}/")).unwrap_or_default())))?;
        let sealed = self.sealing(&c)?;
        drop(c);
        let (id, kind, label, stored, meta, created, updated, last_revealed) = row;
        let value = self.get(sealed, "secrets.value", &stored)?;
        Ok((
            SecretInfo {
                id,
                account: account.map(str::to_owned),
                masked: mask(&kind, &value),
                kind,
                label,
                meta: serde_json::from_str(&meta).unwrap_or(json!({})),
                created,
                updated,
                last_revealed,
            },
            value,
        ))
    }

    /// A secret with its plaintext value (callers mask or audit).
    pub fn secret_get(
        &self,
        account: Option<&str>,
        kind: Option<&str>,
        label: &str,
    ) -> Result<(SecretInfo, Vec<u8>)> {
        self.secret_row(account, kind, label)
    }

    /// Records that a secret was revealed.
    pub fn mark_revealed(&self, id: i64) -> Result<()> {
        self.db().execute(
            "UPDATE secrets SET last_revealed=? WHERE id=?",
            params![now(), id],
        )?;
        Ok(())
    }

    /// Secrets of an account (or vault-wide ones), masked.
    /// Every stored secret value as `(plaintext, mask)`, for output filters that must never
    /// print them (values shorter than `min_len` are left out: they would mask common text).
    pub fn mask_table(&self, min_len: usize) -> Result<Vec<(String, String)>> {
        let (sealed, rows): (bool, Vec<(String, Vec<u8>)>) = {
            let c = self.db();
            let mut stmt = c.prepare("SELECT kind,value FROM secrets")?;
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            (self.sealing(&c)?, rows)
        };
        let mut out = Vec::new();
        for (kind, stored) in rows {
            let Ok(v) = self.get(sealed, "secrets.value", &stored) else {
                continue;
            };
            if v.len() >= min_len
                && let Ok(text) = String::from_utf8(v)
            {
                out.push((mask(&kind, text.as_bytes()), text));
            }
        }
        // Longest first, so a value containing another is replaced whole.
        out.sort_by_key(|(_, t)| std::cmp::Reverse(t.len()));
        Ok(out.into_iter().map(|(m, t)| (t, m)).collect())
    }

    pub fn secret_ls(&self, account: Option<&str>) -> Result<Vec<SecretInfo>> {
        let c = self.db();
        let aid = match account {
            Some(a) => Self::account_id(&c, a)?,
            None => 0,
        };
        let mut stmt = c.prepare(
            "SELECT id,kind,label,value,meta,created,updated,last_revealed FROM secrets WHERE account_id=? AND kind<>'derived' ORDER BY kind,label",
        )?;
        let rows: Vec<_> = stmt
            .query_map(params![aid], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        drop(stmt);
        let sealed = self.sealing(&c)?;
        drop(c);
        rows.into_iter()
            .map(
                |(id, kind, label, stored, meta, created, updated, last_revealed)| {
                    // A sealed vault without its key still lists metadata.
                    let masked = match self.get(sealed, "secrets.value", &stored) {
                        Ok(v) => mask(&kind, &v),
                        Err(_) => format!("‹{kind} sealed›"),
                    };
                    Ok(SecretInfo {
                        id,
                        account: account.map(str::to_owned),
                        masked,
                        kind,
                        label,
                        meta: serde_json::from_str(&meta).unwrap_or(json!({})),
                        created,
                        updated,
                        last_revealed,
                    })
                },
            )
            .collect()
    }

    pub fn secret_rm(&self, account: Option<&str>, label: &str) -> Result<()> {
        let c = self.db();
        let aid = match account {
            Some(a) => Self::account_id(&c, a)?,
            None => 0,
        };
        if c.execute(
            "DELETE FROM secrets WHERE account_id=? AND label=? AND kind<>'derived'",
            params![aid, label],
        )? == 0
        {
            return Err(VaultError::NotFound(format!("secret {label}")));
        }
        self.bump();
        Ok(())
    }

    /// The account's password (kind `password`, label `password`).
    pub fn password(&self, account: &str) -> Result<Vec<u8>> {
        Ok(self
            .secret_row(Some(account), Some("password"), "password")?
            .1)
    }

    // ---- recovery codes ----

    /// Adds recovery codes (kind `recovery_code`, labels `rc1`, `rc2`, …).
    pub fn recovery_add(&self, account: &str, codes: &[String]) -> Result<usize> {
        let mut c = self.db();
        let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let aid = Self::account_id(&tx, account)?;
        // Numbered after the highest label, so a removed code never makes a new one replace
        // a live one.
        let last: i64 = tx.query_row(
            "SELECT COALESCE(MAX(CAST(substr(label,3) AS INTEGER)),0) FROM secrets WHERE account_id=? AND kind='recovery_code' AND label GLOB 'rc[0-9]*'",
            params![aid],
            |r| r.get(0),
        )?;
        for (i, code) in (1i64..).zip(codes) {
            self.secret_put(
                &tx,
                aid,
                "recovery_code",
                &format!("rc{}", last + i),
                code.trim().as_bytes(),
                &json!({"used": false}),
            )?;
        }
        tx.commit()?;
        Ok(codes.len())
    }

    /// The next unused recovery code, marked used (one statement: two callers never get the
    /// same code).
    pub fn recovery_next(&self, account: &str) -> Result<String> {
        let mut c = self.db();
        let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let aid = Self::account_id(&tx, account)?;
        let sealed = self.sealing(&tx)?;
        let stored: Vec<u8> = tx
            .query_row(
                "UPDATE secrets SET meta=?, updated=? WHERE id=(SELECT id FROM secrets WHERE account_id=? AND kind='recovery_code' AND json_type(meta,'$.used') IS NOT 'true' ORDER BY id LIMIT 1) RETURNING value",
                params![json!({"used": true, "used_at": now()}).to_string(), now(), aid],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| VaultError::NotFound(format!("unused recovery code of {account}")))?;
        let value = self.get(sealed, "secrets.value", &stored)?;
        tx.commit()?;
        self.bump();
        Ok(String::from_utf8_lossy(&value).into_owned())
    }

    // ---- OTP ----

    /// Stores an OTP seed under `label` (default `default`), replacing one with that label.
    pub fn otp_add(&self, account: &str, label: &str, spec: &OtpSpec) -> Result<()> {
        if spec.secret.is_empty() {
            return Err(VaultError::Invalid("OTP secret is empty".to_owned()));
        }
        if spec.period == 0 {
            return Err(VaultError::Invalid(
                "OTP period must be at least 1 second".to_owned(),
            ));
        }
        let c = self.db();
        let aid = Self::account_id(&c, account)?;
        let stored = self.put(&c, "otp.secret", &spec.secret)?;
        c.execute(
            "INSERT INTO otp(account_id,label,kind,secret,algorithm,digits,period,t0,counter,issuer) VALUES(?,?,?,?,?,?,?,?,?,?)
             ON CONFLICT(account_id,label) DO UPDATE SET kind=excluded.kind, secret=excluded.secret, algorithm=excluded.algorithm,
             digits=excluded.digits, period=excluded.period, t0=excluded.t0, counter=excluded.counter, issuer=excluded.issuer",
            params![
                aid,
                label,
                spec.kind.as_str(),
                stored,
                spec.algorithm.as_str(),
                spec.digits,
                i64::try_from(spec.period).unwrap_or(30),
                spec.t0,
                i64::try_from(spec.counter).unwrap_or(i64::MAX),
                spec.issuer
            ],
        )?;
        Ok(())
    }

    /// Labels of the OTP seeds of `account`.
    pub fn otp_labels(&self, account: &str) -> Result<Vec<String>> {
        let c = self.db();
        let aid = Self::account_id(&c, account)?;
        let mut st = c.prepare("SELECT label FROM otp WHERE account_id=? ORDER BY id")?;
        let out = st
            .query_map(params![aid], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(out)
    }

    /// The OTP seed of `account` (label `default` unless given).
    pub fn otp_get(&self, account: &str, label: Option<&str>) -> Result<OtpSpec> {
        let c = self.db();
        let aid = Self::account_id(&c, account)?;
        let row = c
            .query_row(
                "SELECT kind,secret,algorithm,digits,period,t0,counter,issuer FROM otp WHERE account_id=? AND (?2 IS NULL OR label=?2) ORDER BY id LIMIT 1",
                params![aid, label],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, u32>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, String>(7)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| VaultError::NotFound(format!("OTP seed of {account}")))?;
        let sealed = self.sealing(&c)?;
        drop(c);
        let (kind, stored, alg, digits, period, t0, counter, issuer) = row;
        Ok(OtpSpec {
            kind: OtpKind::parse(&kind).unwrap_or_default(),
            secret: self.get(sealed, "otp.secret", &stored)?,
            algorithm: Algorithm::parse(&alg).unwrap_or_default(),
            digits,
            period: u64::try_from(period).ok().filter(|p| *p > 0).unwrap_or(30),
            t0,
            counter: u64::try_from(counter).unwrap_or(0),
            issuer,
            account: account.to_owned(),
        })
    }

    /// Changes OTP parameters (any of them, counter rollback included).
    pub fn otp_set(
        &self,
        account: &str,
        label: Option<&str>,
        f: impl FnOnce(&mut OtpSpec),
    ) -> Result<OtpSpec> {
        let mut spec = self.otp_get(account, label)?;
        f(&mut spec);
        let label = match label {
            Some(l) => l.to_owned(),
            None => {
                let c = self.db();
                let aid = Self::account_id(&c, account)?;
                c.query_row(
                    "SELECT label FROM otp WHERE account_id=? ORDER BY id LIMIT 1",
                    params![aid],
                    |r| r.get(0),
                )?
            }
        };
        self.otp_add(account, &label, &spec)?;
        Ok(spec)
    }

    /// The current code of a TOTP/Steam seed at `at` shifted by `window` periods; for HOTP,
    /// the code of the stored counter (not advanced: see [`Self::hotp_next`]).
    pub fn otp_code(
        &self,
        account: &str,
        label: Option<&str>,
        at: i64,
        window: i64,
    ) -> Result<String> {
        let s = self.otp_get(account, label)?;
        Ok(match s.kind {
            OtpKind::Totp => otp::totp(
                s.algorithm,
                &s.secret,
                at.saturating_add(window.saturating_mul(i64::try_from(s.period).unwrap_or(30))),
                s.period,
                s.t0,
                s.digits,
            ),
            OtpKind::Steam => otp::steam(&s.secret, at.saturating_add(window.saturating_mul(30))),
            OtpKind::Hotp => otp::hotp(
                s.algorithm,
                &s.secret,
                s.counter.saturating_add_signed(window),
                s.digits,
            ),
        })
    }

    /// The HOTP code of the stored counter; the counter then advances by one.
    pub fn hotp_next(&self, account: &str, label: Option<&str>) -> Result<(String, u64)> {
        // One UPDATE … RETURNING: concurrent callers each get their own counter value.
        let mut c = self.db();
        let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let aid = Self::account_id(&tx, account)?;
        let sealed = self.sealing(&tx)?;
        let (counter, stored, alg, digits) = tx
            .query_row(
                "UPDATE otp SET counter = CASE WHEN counter < 9223372036854775807 THEN counter + 1 ELSE counter END
                 WHERE id = (SELECT id FROM otp WHERE account_id=?1 AND (?2 IS NULL OR label=?2) ORDER BY id LIMIT 1)
                 RETURNING counter, secret, algorithm, digits",
                params![aid, label],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, u32>(3)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| VaultError::NotFound(format!("OTP seed of {account}")))?;
        let secret = self.get(sealed, "otp.secret", &stored)?;
        tx.commit()?;
        let used = u64::try_from(counter).unwrap_or(0).saturating_sub(1);
        let alg = Algorithm::parse(&alg).unwrap_or_default();
        Ok((otp::hotp(alg, &secret, used, digits), used))
    }

    // ---- passkeys ----

    fn passkey_of(&self, r: &Row<'_>) -> rusqlite::Result<(PasskeyRecord, Vec<u8>)> {
        Ok((
            PasskeyRecord {
                id: r.get(0)?,
                account: r.get(1)?,
                rp_id: r.get(2)?,
                credential_id: r.get(3)?,
                user_handle: r.get(4)?,
                user_name: r.get(5)?,
                alg: r.get(6)?,
                private_key_pkcs8: Vec::new(),
                public_key_cose: r.get(8)?,
                sign_count: r
                    .get::<_, Option<i64>>(9)?
                    .map(|n| u32::try_from(n).unwrap_or(u32::MAX)),
                aaguid: r.get(10)?,
                be: r.get(11)?,
                bs: r.get(12)?,
                discoverable: r.get(13)?,
                large_blob: r.get(14)?,
                origin: r.get(15)?,
                created: r.get(16)?,
                last_used: r.get(17)?,
            },
            r.get(7)?,
        ))
    }

    const PK_SELECT: &'static str = "SELECT p.id,a.name,p.rp_id,p.credential_id,p.user_handle,p.user_name,p.alg,p.private_key_pkcs8,p.public_key_cose,p.sign_count,p.aaguid,p.be,p.bs,p.discoverable,p.large_blob,p.origin,p.created,p.last_used FROM passkeys p JOIN accounts a ON a.id=p.account_id";

    fn passkey_query(
        &self,
        cond: &str,
        args: &[&dyn rusqlite::ToSql],
    ) -> Result<Vec<PasskeyRecord>> {
        let c = self.db();
        let mut stmt = c.prepare(&format!("{} {cond} ORDER BY p.id", Self::PK_SELECT))?;
        let rows: Vec<(PasskeyRecord, Vec<u8>)> = stmt
            .query_map(args, |r| self.passkey_of(r))?
            .collect::<rusqlite::Result<_>>()?;
        drop(stmt);
        let sealed = self.sealing(&c)?;
        drop(c);
        rows.into_iter()
            .map(|(mut p, stored)| {
                p.private_key_pkcs8 = self.get(sealed, "passkeys.private_key_pkcs8", &stored)?;
                Ok(p)
            })
            .collect()
    }

    /// Stores a new passkey and returns it with its id.
    pub fn passkey_insert(&self, p: &PasskeyRecord) -> Result<PasskeyRecord> {
        let c = self.db();
        let aid = Self::account_id(&c, &p.account)?;
        let stored = self.put(&c, "passkeys.private_key_pkcs8", &p.private_key_pkcs8)?;
        c.execute(
            "INSERT INTO passkeys(account_id,rp_id,credential_id,user_handle,user_name,alg,private_key_pkcs8,public_key_cose,sign_count,aaguid,be,bs,discoverable,large_blob,origin,created,last_used)
             VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                aid,
                p.rp_id,
                p.credential_id,
                p.user_handle,
                p.user_name,
                p.alg,
                stored,
                p.public_key_cose,
                p.sign_count.map(i64::from),
                p.aaguid,
                p.be,
                p.bs,
                p.discoverable,
                p.large_blob,
                p.origin,
                if p.created == 0 { now() } else { p.created },
                p.last_used
            ],
        )?;
        let id = c.last_insert_rowid();
        drop(c);
        self.passkey_get(id)
    }

    pub fn passkey_get(&self, id: i64) -> Result<PasskeyRecord> {
        self.passkey_query("WHERE p.id=?", &[&id])?
            .pop()
            .ok_or_else(|| VaultError::NotFound(format!("passkey {id}")))
    }

    /// Passkeys of an account (optionally of one RP).
    pub fn passkey_ls(
        &self,
        account: Option<&str>,
        rp_id: Option<&str>,
    ) -> Result<Vec<PasskeyRecord>> {
        self.passkey_query(
            "WHERE (?1 IS NULL OR a.name=?1) AND (?2 IS NULL OR p.rp_id=?2)",
            &[&account, &rp_id],
        )
    }

    pub fn passkey_by_credential(&self, credential_id: &[u8]) -> Result<Option<PasskeyRecord>> {
        Ok(self
            .passkey_query("WHERE p.credential_id=?", &[&credential_id])?
            .pop())
    }

    /// Writes every field of `p` (raw access: keys, counters, flags, handles).
    pub fn passkey_update(&self, p: &PasskeyRecord) -> Result<PasskeyRecord> {
        let c = self.db();
        let stored = self.put(&c, "passkeys.private_key_pkcs8", &p.private_key_pkcs8)?;
        let n = c.execute(
            "UPDATE passkeys SET rp_id=?,credential_id=?,user_handle=?,user_name=?,alg=?,private_key_pkcs8=?,public_key_cose=?,sign_count=?,aaguid=?,be=?,bs=?,discoverable=?,large_blob=?,origin=?,last_used=? WHERE id=?",
            params![
                p.rp_id,
                p.credential_id,
                p.user_handle,
                p.user_name,
                p.alg,
                stored,
                p.public_key_cose,
                p.sign_count.map(i64::from),
                p.aaguid,
                p.be,
                p.bs,
                p.discoverable,
                p.large_blob,
                p.origin,
                p.last_used,
                p.id
            ],
        )?;
        drop(c);
        if n == 0 {
            return Err(VaultError::NotFound(format!("passkey {}", p.id)));
        }
        self.passkey_get(p.id)
    }

    /// Moves passkey `id`'s counter as `op` says and stamps `last_used`, in one statement
    /// (concurrent signs never reuse a count). Returns the stored count (`None`: counterless;
    /// `Add` keeps it so, `Set` gives it one).
    pub fn passkey_count(
        &self,
        id: i64,
        op: crate::passkey::Counter,
        last_used: i64,
    ) -> Result<Option<u32>> {
        use crate::passkey::Counter;
        let c = self.db();
        let res = match op {
            Counter::Add(k) => c.query_row(
                "UPDATE passkeys SET sign_count = CASE WHEN sign_count IS NULL THEN NULL ELSE MIN(sign_count + ?1, 4294967295) END, last_used=?2 WHERE id=?3 RETURNING sign_count",
                params![i64::from(k), last_used, id],
                |r| r.get::<_, Option<i64>>(0),
            ),
            Counter::Set(n) => c.query_row(
                "UPDATE passkeys SET sign_count=?1, last_used=?2 WHERE id=?3 RETURNING sign_count",
                params![i64::from(n), last_used, id],
                |r| r.get::<_, Option<i64>>(0),
            ),
            Counter::Keep => c.query_row(
                "UPDATE passkeys SET last_used=?1 WHERE id=?2 RETURNING sign_count",
                params![last_used, id],
                |r| r.get::<_, Option<i64>>(0),
            ),
        }
        .optional()?
        .ok_or_else(|| VaultError::NotFound(format!("passkey {id}")))?;
        Ok(res.map(|n| u32::try_from(n).unwrap_or(u32::MAX)))
    }

    /// Raises the counter of the passkey with `credential_id` to `n` when it has one below
    /// `n` (a browser authenticator signed past it); whether it changed.
    pub fn passkey_counter_raise(
        &self,
        credential_id: &[u8],
        n: u32,
        last_used: i64,
    ) -> Result<bool> {
        let changed = self.db().execute(
            "UPDATE passkeys SET sign_count=?1, last_used=?2 WHERE credential_id=?3 AND sign_count IS NOT NULL AND sign_count < ?1",
            params![i64::from(n), last_used, credential_id],
        )?;
        Ok(changed > 0)
    }

    pub fn passkey_rm(&self, id: i64) -> Result<()> {
        if self
            .db()
            .execute("DELETE FROM passkeys WHERE id=?", params![id])?
            == 0
        {
            return Err(VaultError::NotFound(format!("passkey {id}")));
        }
        Ok(())
    }

    // ---- audit ----

    /// Records a reveal, export, forge or other sensitive action.
    pub fn audit(&self, session: &str, action: &str, object: &str, revealed: bool) -> Result<()> {
        self.db().execute(
            "INSERT INTO vault_audit(ts,session,action,object,revealed) VALUES(?,?,?,?,?)",
            params![now(), session, action, object, revealed],
        )?;
        Ok(())
    }

    /// Audit rows, newest first.
    pub fn audit_ls(&self, limit: usize) -> Result<Vec<AuditRow>> {
        let c = self.db();
        let mut stmt = c.prepare(
            "SELECT ts,session,action,object,revealed FROM vault_audit ORDER BY id DESC LIMIT ?",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            Ok(AuditRow {
                ts: r.get(0)?,
                session: r.get(1)?,
                action: r.get(2)?,
                object: r.get(3)?,
                revealed: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // ---- sealing ----

    pub fn status(&self) -> Result<VaultStatus> {
        let c = self.db();
        let count = |t: &str| -> Result<i64> {
            Ok(c.query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0))?)
        };
        Ok(VaultStatus {
            path: self.dir.join("vault.sqlite"),
            sealed: self.sealing(&c)?,
            key_loaded: self.key.lock().unwrap_or_else(|e| e.into_inner()).is_some(),
            accounts: count("accounts")?,
            secrets: count("secrets")?,
            otp: count("otp")?,
            passkeys: count("passkeys")?,
            schema: c.query_row("SELECT v FROM vault_meta WHERE k='schema'", [], |r| {
                r.get(0)
            })?,
        })
    }

    /// Turns sealing on: generates `vault.key` (0600) unless a key is loaded (or
    /// `KAGE_VAULT_KEY` is set), then seals every stored value. Returns the key file path,
    /// or `None` when the key came from the environment.
    pub fn seal(&self) -> Result<Option<PathBuf>> {
        let mut written = None;
        let mut generated = None;
        let sealed = self.sealing(&self.db())?;
        {
            let mut k = self.key.lock().unwrap_or_else(|e| e.into_inner());
            if k.is_none() && sealed {
                // Sealed with a key that is not loaded: a new key would open nothing.
                return Err(VaultError::Sealed);
            }
            if k.is_none() {
                let hex = SealKey::generate_hex()?;
                let key = SealKey::parse(&hex)?;
                let path = write_key_file(&self.dir, &hex)?;
                *k = Some(key);
                written = Some(path.clone());
                generated = Some(path);
            } else if std::env::var("KAGE_VAULT_KEY").map_or(true, |v| v.trim().is_empty()) {
                written = Some(self.dir.join("vault.key"));
            }
        }
        if let Err(e) = self.rewrap(true) {
            // Nothing was sealed with a key generated here: drop it rather than leave a key
            // file that suggests the vault is sealed.
            if let Some(path) = generated {
                let _ = fs::remove_file(path);
                *self.key.lock().unwrap_or_else(|e| e.into_inner()) = None;
            }
            return Err(e);
        }
        self.scrub()?;
        Ok(written)
    }

    /// Rewrites the database so freed pages (and the WAL) no longer hold the plaintext that
    /// sealing replaced.
    fn scrub(&self) -> Result<()> {
        self.db().execute_batch(
            "PRAGMA wal_checkpoint(TRUNCATE); VACUUM; PRAGMA wal_checkpoint(TRUNCATE);",
        )?;
        Ok(())
    }

    /// Turns sealing off: every value is stored in plaintext again (needs the key).
    pub fn unseal(&self) -> Result<()> {
        self.rewrap(false)
    }

    fn rewrap(&self, seal: bool) -> Result<()> {
        let mut c = self.db();
        let tx = c.transaction()?;
        // The vault's mode says what the values are: in an unsealed vault a value that looks
        // sealed (`enc:v1:…`) is plaintext and is sealed as such.
        let was = self.sealing(&tx)?;
        if was == seal {
            return Ok(());
        }
        let key = self.key.lock().unwrap_or_else(|e| e.into_inner());
        let k = key.as_ref().ok_or(VaultError::Sealed)?;
        for (table, col) in SEALED_COLUMNS {
            let aad = format!("{table}.{col}");
            let rows: Vec<(i64, Vec<u8>)> = {
                let mut stmt = tx.prepare(&format!("SELECT id,{col} FROM {table}"))?;
                let r = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
                r.collect::<rusqlite::Result<_>>()?
            };
            for (id, stored) in rows {
                let plain = if was {
                    k.open(
                        &aad,
                        std::str::from_utf8(&stored).map_err(|_| SealError::Malformed)?,
                    )?
                } else {
                    stored
                };
                let out = if seal {
                    k.seal(&aad, &plain)?.into_bytes()
                } else {
                    plain
                };
                tx.execute(
                    &format!("UPDATE {table} SET {col}=? WHERE id=?"),
                    params![out, id],
                )?;
            }
        }
        if seal {
            tx.execute(
                "INSERT OR REPLACE INTO vault_meta(k,v) VALUES('seal','aes256gcm')",
                [],
            )?;
        } else {
            tx.execute("DELETE FROM vault_meta WHERE k='seal'", [])?;
        }
        drop(key);
        tx.commit()?;
        self.bump();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seal::is_sealed;

    #[test]
    fn mask_generation_bumps_on_secret_writes() {
        let (d, v) = vault("maskgen");
        let g0 = v.mask_generation();
        v.secret_set(None, "token", "t1", b"abcdefgh", &json!({}))
            .unwrap();
        assert!(v.mask_generation() > g0);
        let g1 = v.mask_generation();
        v.secret_rm(None, "t1").unwrap();
        assert!(v.mask_generation() > g1);
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn gen_password_holds_every_class_at_every_length() {
        let classes: [&[u8]; 4] = [
            b"abcdefghijkmnopqrstuvwxyz",
            b"ABCDEFGHJKLMNPQRSTUVWXYZ",
            b"23456789",
            b"!#%+-=?@_",
        ];
        for len in [0, 1, 4, 5, 6, 7, 8, 9, 16, 24, 256, 300] {
            for _ in 0..200 {
                let pw = gen_password(len).expect("random");
                assert_eq!(pw.len(), len.clamp(4, 256), "{pw}");
                for class in classes {
                    assert!(pw.bytes().any(|b| class.contains(&b)), "{pw} lacks a class");
                }
            }
        }
    }

    #[test]
    fn secret_set_refuses_the_derived_kind() {
        let (d, v) = vault("derived-kind");
        assert!(matches!(
            v.secret_set(None, DERIVED_KIND, "d1", b"abcdefgh", &json!({})),
            Err(VaultError::Invalid(_))
        ));
        assert_eq!(v.derived_clear().unwrap(), 0);
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn secret_rm_leaves_derived_values() {
        let (d, v) = vault("derived-rm");
        assert!(v.derived_put("d1", b"abcdefgh", 10).unwrap());
        assert!(matches!(
            v.secret_rm(None, "d1"),
            Err(VaultError::NotFound(_))
        ));
        assert_eq!(v.derived_clear().unwrap(), 1);
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn secret_set_returns_the_stored_row() {
        let (d, v) = vault("secret-row");
        let first = v
            .secret_set(None, "token", "t", b"first-value", &json!({}))
            .unwrap();
        let second = v
            .secret_set(None, "token", "t", b"second-value-longer", &json!({"k": 1}))
            .unwrap();
        assert_eq!(first.id, second.id);
        assert_eq!(second.masked, mask("token", b"second-value-longer"));
        assert_eq!(second.meta, json!({"k": 1}));
        assert!(second.updated >= second.created);
        let listed = v.secret_ls(None).unwrap();
        assert_eq!(listed, [second]);
        let _ = fs::remove_dir_all(d);
    }

    fn vault(name: &str) -> (PathBuf, Vault) {
        let d = std::env::temp_dir().join(format!("kage-vault-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let v = Vault::open(&d).unwrap();
        (d, v)
    }

    #[test]
    fn accounts_secrets_and_masking() {
        let (d, v) = vault("acct");
        let a = v
            .account_new(&Account {
                name: "alice".into(),
                target: "t.com".into(),
                role: "admin".into(),
                tenant: "a".into(),
                ..Account::default()
            })
            .unwrap();
        assert_eq!(a.source, "user");
        assert!(
            v.account_new(&Account {
                name: "alice".into(),
                ..Account::default()
            })
            .is_err()
        );
        let pw = gen_password(24).unwrap();
        let info = v
            .secret_set(
                Some("alice"),
                "password",
                "password",
                pw.as_bytes(),
                &json!({}),
            )
            .unwrap();
        assert!(info.masked.starts_with("‹password len=24 sha256:"));
        assert!(!info.masked.contains(&pw));
        assert_eq!(v.password("alice").unwrap(), pw.as_bytes());
        v.account_set(
            "alice",
            &AccountPatch {
                role: Some("user".into()),
                ..AccountPatch::default()
            },
        )
        .unwrap();
        assert_eq!(
            v.account_ls(&AccountFilter {
                role: Some("user".into()),
                ..AccountFilter::default()
            })
            .unwrap()
            .len(),
            1
        );
        v.recovery_add("alice", &["r-1".into(), "r-2".into()])
            .unwrap();
        assert_eq!(v.recovery_next("alice").unwrap(), "r-1");
        assert_eq!(v.recovery_next("alice").unwrap(), "r-2");
        assert!(v.recovery_next("alice").is_err());
        v.account_rm("alice").unwrap();
        assert!(v.secret_ls(None).unwrap().is_empty());
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn otp_codes_and_counter_rollback() {
        let (d, v) = vault("otp");
        v.account_new(&Account {
            name: "bob".into(),
            ..Account::default()
        })
        .unwrap();
        v.otp_add(
            "bob",
            "default",
            &OtpSpec {
                secret: b"12345678901234567890".to_vec(),
                digits: 8,
                ..OtpSpec::default()
            },
        )
        .unwrap();
        assert_eq!(v.otp_code("bob", None, 59, 0).unwrap(), "94287082");
        assert_eq!(v.otp_code("bob", None, 29, 1).unwrap(), "94287082");
        assert!(v.otp_code("bob", None, i64::MAX, i64::MAX).is_ok());
        v.otp_set("bob", None, |s| {
            s.kind = OtpKind::Hotp;
            s.digits = 6;
            s.counter = 0;
        })
        .unwrap();
        assert_eq!(v.hotp_next("bob", None).unwrap(), ("755224".to_owned(), 0));
        assert_eq!(v.hotp_next("bob", None).unwrap(), ("287082".to_owned(), 1));
        v.otp_set("bob", None, |s| s.counter = 0).unwrap();
        assert_eq!(v.hotp_next("bob", None).unwrap().0, "755224");
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn sealing_roundtrip_and_missing_key() {
        let (d, v) = vault("seal");
        v.account_new(&Account {
            name: "c".into(),
            ..Account::default()
        })
        .unwrap();
        v.secret_set(Some("c"), "token", "api", b"tok-123", &json!({}))
            .unwrap();
        let key = v.seal().unwrap().unwrap();
        assert!(key.is_file());
        let raw: Vec<u8> = v
            .db()
            .query_row("SELECT value FROM secrets", [], |r| r.get(0))
            .unwrap();
        assert!(is_sealed(&raw));
        assert_eq!(v.secret_get(Some("c"), None, "api").unwrap().1, b"tok-123");
        drop(v);
        let hex = fs::read_to_string(&key).unwrap();
        fs::remove_file(&key).unwrap();
        let v = Vault::open(&d).unwrap();
        assert!(matches!(
            v.secret_get(Some("c"), None, "api"),
            Err(VaultError::Sealed)
        ));
        assert!(v.secret_ls(Some("c")).unwrap()[0].masked.contains("sealed"));
        drop(v);
        fs::write(&key, hex).unwrap();
        let v = Vault::open(&d).unwrap();
        v.unseal().unwrap();
        assert!(!v.status().unwrap().sealed);
        assert_eq!(v.secret_get(Some("c"), None, "api").unwrap().1, b"tok-123");
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn the_vault_mode_decides_what_a_value_is() {
        let (d, v) = vault("mode");
        v.secret_set(None, "token", "t", b"enc:v1:hello", &json!({}))
            .unwrap();
        assert_eq!(v.secret_get(None, None, "t").unwrap().1, b"enc:v1:hello");
        v.seal().unwrap();
        assert_eq!(v.secret_get(None, None, "t").unwrap().1, b"enc:v1:hello");
        v.unseal().unwrap();
        assert_eq!(v.secret_get(None, None, "t").unwrap().1, b"enc:v1:hello");
        v.seal().unwrap();
        // A plaintext row slipped into a sealed vault is refused, not served.
        v.db()
            .execute("UPDATE secrets SET value=x'6869' WHERE label='t'", [])
            .unwrap();
        assert!(matches!(
            v.secret_get(None, None, "t"),
            Err(VaultError::Seal(SealError::Malformed))
        ));
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn recovery_codes_never_overwrite_live_ones() {
        let (d, v) = vault("rc");
        v.account_new(&Account {
            name: "r".into(),
            ..Account::default()
        })
        .unwrap();
        v.recovery_add("r", &["r-1".into(), "r-2".into()]).unwrap();
        v.secret_rm(Some("r"), "rc1").unwrap();
        v.recovery_add("r", &["r-3".into()]).unwrap();
        assert_eq!(v.recovery_next("r").unwrap(), "r-2");
        assert_eq!(v.recovery_next("r").unwrap(), "r-3");
        assert!(v.recovery_next("r").is_err());
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn hotp_counters_are_never_shared() {
        let (d, v) = vault("hotp");
        v.account_new(&Account {
            name: "h".into(),
            ..Account::default()
        })
        .unwrap();
        v.otp_add(
            "h",
            "default",
            &OtpSpec {
                kind: OtpKind::Hotp,
                secret: b"12345678901234567890".to_vec(),
                ..OtpSpec::default()
            },
        )
        .unwrap();
        let v = std::sync::Arc::new(v);
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let v = std::sync::Arc::clone(&v);
                std::thread::spawn(move || {
                    (0..10)
                        .map(|_| v.hotp_next("h", None).unwrap().1)
                        .collect::<Vec<u64>>()
                })
            })
            .collect();
        let mut used: Vec<u64> = workers
            .into_iter()
            .flat_map(|w| w.join().unwrap())
            .collect();
        used.sort_unstable();
        assert_eq!(used, (0..80).collect::<Vec<u64>>());
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn sealing_leaves_no_plaintext_behind() {
        let (d, v) = vault("scrub");
        let secret = b"plaintext-secret-0123456789";
        v.secret_set(None, "token", "s", secret, &json!({}))
            .unwrap();
        v.seal().unwrap();
        assert!(!d.join("vault.key.tmp").exists());
        let wal = d.join("vault.sqlite-wal");
        assert!(!wal.exists() || fs::metadata(&wal).unwrap().len() == 0);
        let db = fs::read(d.join("vault.sqlite")).unwrap();
        assert!(
            !db.windows(secret.len()).any(|w| w == secret),
            "the database file still holds the plaintext"
        );
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn otp_period_zero_is_refused() {
        let (d, v) = vault("period");
        v.account_new(&Account {
            name: "p".into(),
            ..Account::default()
        })
        .unwrap();
        let err = v.otp_add(
            "p",
            "default",
            &OtpSpec {
                secret: b"k".to_vec(),
                period: 0,
                ..OtpSpec::default()
            },
        );
        assert!(matches!(err, Err(VaultError::Invalid(_))));
        fs::remove_dir_all(d).unwrap();
    }
}

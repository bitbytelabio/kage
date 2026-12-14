//! `kage vault import fujin`: accounts from CSV files the user exported from FUJIN's Postgres
//! with stock `psql \copy … CSV HEADER` (migrations 0042/0043 column layout). Sealed values
//! (`enc:v1:`) are opened with FUJIN's key; legacy plaintext passes through. No FUJIN code or
//! database driver is involved.

use std::collections::{HashMap, HashSet};

use serde::Serialize;
use serde_json::json;

use crate::otp::{Algorithm, base32_decode};
use crate::otpauth::{OtpKind, OtpSpec};
use crate::seal::{SealKey, is_sealed};
use crate::{Account, Result, Vault, VaultError};

/// AAD of `test_accounts.password` (moved verbatim from `task_credentials`).
const AAD_PASSWORD: &str = "task_credentials.password";
const AAD_TOTP: &str = "test_accounts.totp_secret";
const AAD_MB_SECRET: &str = "mailboxes.secret_key";
const AAD_MB_PRIVATE: &str = "mailboxes.private_key";

/// Parses RFC 4180 CSV (psql's `CSV` format): quoted fields, `""` escapes, newlines in quotes.
pub fn parse_csv(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    let mut any = false;
    while let Some(c) = chars.next() {
        any = true;
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    field.push('"');
                    chars.next();
                }
                '"' => quoted = false,
                _ => field.push(c),
            }
            continue;
        }
        match c {
            '"' => quoted = true,
            ',' => row.push(std::mem::take(&mut field)),
            '\r' => {}
            '\n' => {
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
                any = false;
            }
            _ => field.push(c),
        }
    }
    if any {
        row.push(field);
        rows.push(row);
    }
    rows
}

/// CSV rows as header → value maps.
fn records(text: &str) -> Vec<HashMap<String, String>> {
    let mut rows = parse_csv(text).into_iter();
    let Some(head) = rows.next() else {
        return Vec::new();
    };
    rows.filter(|r| r.iter().any(|f| !f.is_empty()))
        .map(|r| head.iter().cloned().zip(r).collect())
        .collect()
}

/// A FUJIN mailbox the daemon registers (fumi address, or a restorable Interactsh session).
#[derive(Debug, Clone, Default, Serialize)]
pub struct ImportedMailbox {
    pub fujin_id: String,
    pub provider: String,
    pub address: String,
    pub server: String,
    pub endpoint: String,
    pub correlation_id: String,
    #[serde(skip_serializing)]
    pub secret_key: String,
    /// Base64 PKCS#8 DER of the session's RSA key.
    #[serde(skip_serializing)]
    pub private_key: String,
    /// Accounts that use it.
    pub accounts: Vec<String>,
}

/// What an import did.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ImportReport {
    pub accounts: Vec<String>,
    pub skipped: Vec<String>,
    pub mailboxes: Vec<ImportedMailbox>,
}

/// The FUJIN export to import.
#[derive(Debug, Default)]
pub struct FujinExport<'a> {
    pub accounts_csv: &'a str,
    pub task_accounts_csv: Option<&'a str>,
    pub mailboxes_csv: Option<&'a str>,
    /// Only accounts linked to this task (needs `task_accounts_csv`).
    pub task: Option<i64>,
}

fn open(key: Option<&SealKey>, aad: &str, v: &str) -> Result<String> {
    if v.is_empty() || !is_sealed(v.as_bytes()) {
        return Ok(v.to_owned());
    }
    let k = key.ok_or_else(|| {
        VaultError::Invalid(format!("a sealed {aad} value needs FUJIN's key (--key)"))
    })?;
    let plain = k.open(aad, v)?;
    String::from_utf8(plain).map_err(|_| VaultError::Invalid(format!("{aad}: not UTF-8")))
}

/// `username@domain`, reduced to the vault's name alphabet.
fn account_name(username: &str, domain: &str) -> String {
    let raw = if username.contains('@') {
        username.to_owned()
    } else {
        format!("{username}@{domain}")
    };
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "-_.@".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect()
}

impl Vault {
    /// Imports FUJIN test accounts (+ password, TOTP, mailbox links). Existing names are
    /// skipped, never overwritten.
    pub fn import_fujin(&self, x: &FujinExport<'_>, key: Option<&SealKey>) -> Result<ImportReport> {
        let only: Option<HashSet<String>> = match (x.task, x.task_accounts_csv) {
            (Some(t), Some(csv)) => Some(
                records(csv)
                    .into_iter()
                    .filter(|r| r.get("task_id").and_then(|v| v.parse::<i64>().ok()) == Some(t))
                    .filter_map(|r| r.get("account_id").cloned())
                    .collect(),
            ),
            (Some(_), None) => {
                return Err(VaultError::Invalid("--task needs --task-accounts".into()));
            }
            _ => None,
        };
        let mut boxes: HashMap<String, ImportedMailbox> = HashMap::new();
        if let Some(csv) = x.mailboxes_csv {
            for r in records(csv) {
                let g = |k: &str| r.get(k).cloned().unwrap_or_default();
                let id = g("id");
                boxes.insert(
                    id.clone(),
                    ImportedMailbox {
                        fujin_id: id,
                        provider: if g("provider").is_empty() {
                            "oast".into()
                        } else {
                            g("provider")
                        },
                        address: g("address"),
                        server: g("server"),
                        endpoint: g("endpoint"),
                        correlation_id: g("correlation_id"),
                        secret_key: open(key, AAD_MB_SECRET, &g("secret_key"))?,
                        private_key: open(key, AAD_MB_PRIVATE, &g("private_key"))?,
                        accounts: Vec::new(),
                    },
                );
            }
        }
        let mut rep = ImportReport::default();
        for r in records(x.accounts_csv) {
            let g = |k: &str| r.get(k).cloned().unwrap_or_default();
            if let Some(only) = &only
                && !only.contains(&g("id"))
            {
                continue;
            }
            let name = account_name(&g("username"), &g("domain"));
            if self.account_get(&name).is_ok() {
                rep.skipped.push(format!("{name}: exists"));
                continue;
            }
            // Opened and validated before anything is written: a bad key or TOTP spec
            // leaves no half-imported account.
            let pw = open(key, AAD_PASSWORD, &g("password"))?;
            let seed = open(key, AAD_TOTP, &g("totp_secret"))?;
            let otp_spec = if !seed.is_empty() {
                let secret = base32_decode(&seed).ok_or_else(|| {
                    VaultError::Invalid(format!("{name}: TOTP secret is not base32"))
                })?;
                let period: u64 = g("totp_period").parse().unwrap_or(30);
                if period == 0 {
                    return Err(VaultError::Invalid(format!(
                        "{name}: OTP period must be at least 1 second"
                    )));
                }
                Some(OtpSpec {
                    kind: OtpKind::Totp,
                    secret,
                    algorithm: Algorithm::parse(&g("totp_algorithm")).unwrap_or(Algorithm::Sha1),
                    digits: g("totp_digits").parse().unwrap_or(6),
                    period,
                    account: name.clone(),
                    issuer: g("domain"),
                    ..OtpSpec::default()
                })
            } else {
                None
            };
            let mut notes = g("note");
            if !g("login_url").is_empty() {
                notes = format!(
                    "{}login: {}",
                    if notes.is_empty() {
                        String::new()
                    } else {
                        format!("{notes}\n")
                    },
                    g("login_url")
                );
            }
            let mailbox_id = g("mailbox_id");
            let email = match boxes.get(&mailbox_id) {
                Some(b) => b.address.clone(),
                None if g("username").contains('@') => g("username"),
                None => String::new(),
            };
            let account = Account {
                name: name.clone(),
                target: g("domain"),
                username: g("username"),
                email,
                role: g("role"),
                notes,
                source: "import:fujin".to_owned(),
                tags: vec![format!("fujin:{}", g("id"))],
                ..Account::default()
            };
            let created = self.with_tx(|tx| {
                if Self::account_get_tx(tx, &name).is_ok() {
                    return Ok(false);
                }
                Self::account_new_tx(tx, &account)?;
                if !pw.is_empty() {
                    self.secret_set_tx(
                        tx,
                        Some(&name),
                        "password",
                        "password",
                        pw.as_bytes(),
                        &json!({"source": "import:fujin"}),
                    )?;
                }
                if let Some(spec) = &otp_spec {
                    self.otp_add_tx(tx, &name, "default", spec)?;
                }
                Ok(true)
            })?;
            if !created {
                rep.skipped.push(format!("{name}: exists"));
                continue;
            }
            if let Some(b) = boxes.get_mut(&mailbox_id) {
                b.accounts.push(name.clone());
            }
            rep.accounts.push(name);
        }
        rep.mailboxes = boxes
            .into_values()
            .filter(|b| !b.accounts.is_empty())
            .collect();
        rep.mailboxes.sort_by(|a, b| a.address.cmp(&b.address));
        Ok(rep)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_handles_quotes_commas_and_newlines() {
        let rows = parse_csv("a,b,c\n1,\"x, \"\"y\"\"\",\"line1\nline2\"\n2,,\n");
        assert_eq!(
            rows,
            vec![
                vec!["a", "b", "c"],
                vec!["1", "x, \"y\"", "line1\nline2"],
                vec!["2", "", ""]
            ]
        );
    }

    #[test]
    fn imports_sealed_accounts_with_totp_and_mailbox() {
        let dir = std::env::temp_dir().join(format!("kv-imp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let v = Vault::open(&dir).unwrap();
        let key = SealKey::parse(&SealKey::generate_hex().unwrap()).unwrap();
        let pw = key.seal(AAD_PASSWORD, b"hunter2").unwrap();
        let seed = key
            .seal(AAD_TOTP, b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
            .unwrap();
        let accounts = format!(
            "id,domain,username,password,source,role,login_url,note,totp_secret,totp_algorithm,totp_digits,totp_period,mailbox_id\n\
             7,t.com,alice,{pw},user,admin,https://t.com/login,\"hi, there\",{seed},SHA1,8,30,3\n\
             8,t.com,bob,plain,user,user,,,,SHA1,6,30,\n\
             9,u.com,carol,x,user,,,,,SHA1,6,30,\n"
        );
        let tasks = "task_id,account_id,created_at\n5,7,now\n5,8,now\n6,9,now\n";
        let boxes = "id,server,endpoint,correlation_id,secret_key,private_key,domain,address,label,created_task_id,last_error,created_at,updated_at,provider\n3,,,,,,,k-1@mail.t,,,,,,fumi\n";
        let rep = v
            .import_fujin(
                &FujinExport {
                    accounts_csv: &accounts,
                    task_accounts_csv: Some(tasks),
                    mailboxes_csv: Some(boxes),
                    task: Some(5),
                },
                Some(&key),
            )
            .unwrap();
        assert_eq!(rep.accounts, ["alice@t.com", "bob@t.com"]);
        assert_eq!(rep.mailboxes[0].address, "k-1@mail.t");
        let a = v.account_get("alice@t.com").unwrap();
        assert_eq!(
            (a.role.as_str(), a.email.as_str(), a.source.as_str()),
            ("admin", "k-1@mail.t", "import:fujin")
        );
        assert!(a.notes.contains("login: https://t.com/login"));
        let (_, p) = v.secret_get(Some("alice@t.com"), None, "password").unwrap();
        assert_eq!(p, b"hunter2");
        let (_, p) = v.secret_get(Some("bob@t.com"), None, "password").unwrap();
        assert_eq!(p, b"plain");
        let dave = format!("id,domain,username,password\n10,t.com,dave,{pw}\n");
        assert!(
            v.import_fujin(
                &FujinExport {
                    accounts_csv: &dave,
                    ..FujinExport::default()
                },
                None
            )
            .is_err(),
            "sealed without a key"
        );
        assert!(
            v.account_get("dave@t.com").is_err(),
            "nothing half-imported"
        );
        let again = v
            .import_fujin(
                &FujinExport {
                    accounts_csv: &accounts,
                    ..FujinExport::default()
                },
                Some(&key),
            )
            .unwrap();
        assert_eq!(again.accounts, ["carol@u.com"]);
        assert_eq!(again.skipped.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bad_totp_or_sealed_vault_leaves_no_half_imported_account() {
        let dir = std::env::temp_dir().join(format!("kv-imp-atom-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let v = Vault::open(&dir).unwrap();
        let boxes = "id,server,endpoint,correlation_id,secret_key,private_key,domain,address,label,created_task_id,last_error,created_at,updated_at,provider\n3,,,,,,,k-1@mail.t,,,,,,fumi\n";

        // 1. Invalid base32 TOTP seed leaves no account or password behind.
        let bad_seed = "id,domain,username,password,totp_secret,totp_period,mailbox_id\n\
                        1,t.com,eve,pw1,!!!,30,3\n";
        assert!(matches!(
            v.import_fujin(
                &FujinExport {
                    accounts_csv: bad_seed,
                    mailboxes_csv: Some(boxes),
                    ..FujinExport::default()
                },
                None
            ),
            Err(VaultError::Invalid(_))
        ));
        assert!(v.account_get("eve@t.com").is_err());

        // 2. totp_period=0 leaves no account or password behind.
        let bad_period = "id,domain,username,password,totp_secret,totp_period,mailbox_id\n\
                          1,t.com,eve,pw1,GEZDGNBVGY3TQOJQ,0,3\n";
        assert!(matches!(
            v.import_fujin(
                &FujinExport {
                    accounts_csv: bad_period,
                    mailboxes_csv: Some(boxes),
                    ..FujinExport::default()
                },
                None
            ),
            Err(VaultError::Invalid(_))
        ));
        assert!(v.account_get("eve@t.com").is_err());

        // 3. After fixing the CSV, re-import succeeds completely (not skipped).
        let fixed = "id,domain,username,password,totp_secret,totp_period,mailbox_id\n\
                     1,t.com,eve,pw1,GEZDGNBVGY3TQOJQ,30,3\n";
        let rep = v
            .import_fujin(
                &FujinExport {
                    accounts_csv: fixed,
                    mailboxes_csv: Some(boxes),
                    ..FujinExport::default()
                },
                None,
            )
            .unwrap();
        assert_eq!(rep.accounts, ["eve@t.com"]);
        assert_eq!(rep.mailboxes[0].accounts, ["eve@t.com"]);
        assert_eq!(v.password("eve@t.com").unwrap(), b"pw1");
        assert!(v.otp_get("eve@t.com", None).is_ok());

        // 4. Mid-row failure inside the transaction (sealed vault with missing key fails on
        //    secret_set_tx / otp_add_tx) rolls back account_new_tx atomically.
        let key_path = v.seal().unwrap().unwrap();
        drop(v);
        std::fs::remove_file(&key_path).unwrap();
        let locked = Vault::open(&dir).unwrap();
        let frank = "id,domain,username,password,totp_secret,totp_period\n\
                     2,t.com,frank,pw2,GEZDGNBVGY3TQOJQ,30\n";
        assert!(matches!(
            locked.import_fujin(
                &FujinExport {
                    accounts_csv: frank,
                    ..FujinExport::default()
                },
                None
            ),
            Err(VaultError::Sealed)
        ));
        assert!(locked.account_get("frank@t.com").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

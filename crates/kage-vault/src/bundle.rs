//! Account bundles for `.kpack` files: the metadata part always travels; the secret part
//! (secret values, recovery codes, OTP seeds, passkey private keys) only with
//! `--include-secrets`, encrypted to a passphrase with `age` (scrypt).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::otpauth::OtpSpec;
use crate::{Account, PasskeyRecord, Result, Vault, VaultError};

/// One account without secret material: identity, OTP parameters (no seed), passkey ids and
/// secret labels.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountMeta {
    pub account: Account,
    pub secret_labels: Vec<(String, String)>,
    pub otp_labels: Vec<String>,
    pub passkeys: Vec<PasskeyRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SecretItem {
    kind: String,
    label: String,
    value: String,
    meta: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PasskeyItem {
    credential_id: String,
    private_key_pkcs8: String,
}

/// The secret material of one account.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSecrets {
    pub account: String,
    secrets: Vec<SecretItem>,
    otp: Vec<(String, OtpSpec)>,
    passkeys: Vec<PasskeyItem>,
}

/// Encrypts `plain` to a passphrase (age scrypt recipient).
pub fn seal_passphrase(passphrase: &str, plain: &[u8]) -> Result<Vec<u8>> {
    let r = age::scrypt::Recipient::new(age::secrecy::SecretString::from(passphrase.to_owned()));
    age::encrypt(&r, plain).map_err(|e| VaultError::Invalid(format!("age encrypt: {e}")))
}

/// Opens [`seal_passphrase`] output.
pub fn open_passphrase(passphrase: &str, sealed: &[u8]) -> Result<Vec<u8>> {
    let id = age::scrypt::Identity::new(age::secrecy::SecretString::from(passphrase.to_owned()));
    age::decrypt(&id, sealed)
        .map_err(|e| VaultError::Invalid(format!("age decrypt (wrong passphrase?): {e}")))
}

impl Vault {
    /// The shareable metadata of `name`.
    pub fn account_meta(&self, name: &str) -> Result<AccountMeta> {
        let account = self.account_get(name)?;
        let secret_labels = self
            .secret_ls(Some(name))?
            .into_iter()
            .map(|s| (s.kind, s.label))
            .collect();
        let otp_labels = self.otp_labels(name)?;
        let passkeys = self.passkey_ls_meta(Some(name), None)?;
        Ok(AccountMeta {
            account,
            secret_labels,
            otp_labels,
            passkeys,
        })
    }

    /// The secret material of `name`.
    pub fn account_secrets(&self, name: &str) -> Result<AccountSecrets> {
        let mut secrets = Vec::new();
        for s in self.secret_ls(Some(name))? {
            let (_, v) = self.secret_get(Some(name), Some(&s.kind), &s.label)?;
            secrets.push(SecretItem {
                kind: s.kind,
                label: s.label,
                value: STANDARD.encode(v),
                meta: s.meta,
            });
        }
        let mut otp = Vec::new();
        for l in self.otp_labels(name)? {
            otp.push((l.clone(), self.otp_get(name, Some(&l))?));
        }
        let passkeys = self
            .passkey_ls(Some(name), None)?
            .into_iter()
            .map(|p| PasskeyItem {
                credential_id: STANDARD.encode(&p.credential_id),
                private_key_pkcs8: STANDARD.encode(&p.private_key_pkcs8),
            })
            .collect();
        Ok(AccountSecrets {
            account: name.to_owned(),
            secrets,
            otp,
            passkeys,
        })
    }

    /// Creates an account from a pack (`source` records where it came from); `Ok(false)` when
    /// the name exists (never overwritten). Passkeys arrive without keys unless `secrets` has them.
    pub fn restore_account(
        &self,
        m: &AccountMeta,
        secrets: Option<&AccountSecrets>,
        source: &str,
    ) -> Result<bool> {
        let mut a = m.account.clone();
        match self.account_get(&m.account.name) {
            // The same pack imported again with its passphrase: add the secrets it lacked.
            Ok(existing) if existing.source == source && secrets.is_some() => {}
            Ok(_) => return Ok(false),
            Err(_) => {
                a.source = source.to_owned();
                a.mailbox.clear();
                a.browser_profile.clear();
                self.account_new(&a)?;
            }
        }
        let Some(s) = secrets else { return Ok(true) };
        let have: Vec<(String, String)> = self
            .secret_ls(Some(&a.name))?
            .into_iter()
            .map(|x| (x.kind, x.label))
            .collect();
        let have_otp = self.otp_labels(&a.name)?;
        let have_pk: Vec<Vec<u8>> = self
            .passkey_ls_meta(Some(&a.name), None)?
            .into_iter()
            .map(|p| p.credential_id)
            .collect();
        let b64 = |v: &str| {
            STANDARD
                .decode(v)
                .map_err(|e| VaultError::Invalid(format!("pack: {e}")))
        };
        for it in s
            .secrets
            .iter()
            .filter(|it| !have.iter().any(|(k, l)| *k == it.kind && *l == it.label))
            // A derived value is never stored from outside (secret_set refuses the kind).
            .filter(|it| it.kind != crate::store::DERIVED_KIND)
        {
            let mut meta = it.meta.clone();
            if let Some(o) = meta.as_object_mut() {
                o.insert("source".into(), json!(source));
            }
            self.secret_set(Some(&a.name), &it.kind, &it.label, &b64(&it.value)?, &meta)?;
        }
        for (label, spec) in s.otp.iter().filter(|(l, _)| !have_otp.contains(l)) {
            self.otp_add(&a.name, label, spec)?;
        }
        for p in m
            .passkeys
            .iter()
            .filter(|p| !have_pk.contains(&p.credential_id))
        {
            let cred = STANDARD.encode(&p.credential_id);
            let Some(k) = s.passkeys.iter().find(|k| k.credential_id == cred) else {
                continue;
            };
            let mut rec = p.clone();
            rec.account.clone_from(&a.name);
            rec.private_key_pkcs8 = b64(&k.private_key_pkcs8)?;
            rec.origin = "import".to_owned();
            self.passkey_insert(&rec)?;
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::passkey::NewPasskey;

    #[test]
    fn accounts_move_with_secrets_only_under_the_passphrase() {
        let base = std::env::temp_dir().join(format!("kv-bundle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let a = Vault::open(&base.join("a")).unwrap();
        a.account_new(&Account {
            name: "alice".into(),
            role: "admin".into(),
            ..Account::default()
        })
        .unwrap();
        a.secret_set(Some("alice"), "password", "password", b"pw1", &json!({}))
            .unwrap();
        a.otp_add(
            "alice",
            "default",
            &OtpSpec {
                secret: b"12345678901234567890".to_vec(),
                ..OtpSpec::default()
            },
        )
        .unwrap();
        a.passkey_new(&NewPasskey {
            account: "alice".into(),
            rp_id: "t.com".into(),
            ..NewPasskey::default()
        })
        .unwrap();

        let meta = a.account_meta("alice").unwrap();
        let meta_json = serde_json::to_string(&meta).unwrap();
        assert!(!meta_json.contains("pw1") && meta.passkeys[0].private_key_pkcs8.is_empty());
        let sealed = seal_passphrase(
            "hunter2",
            &serde_json::to_vec(&a.account_secrets("alice").unwrap()).unwrap(),
        )
        .unwrap();
        assert!(open_passphrase("wrong", &sealed).is_err());
        let secrets: AccountSecrets =
            serde_json::from_slice(&open_passphrase("hunter2", &sealed).unwrap()).unwrap();

        let b = Vault::open(&base.join("b")).unwrap();
        let meta: AccountMeta = serde_json::from_str(&meta_json).unwrap();
        assert!(
            b.restore_account(&meta, None, "pack:projA").unwrap(),
            "metadata first"
        );
        assert!(b.password("alice").is_err());
        assert!(
            b.restore_account(&meta, Some(&secrets), "pack:projA")
                .unwrap(),
            "then the secrets"
        );
        assert!(
            !b.restore_account(&meta, None, "pack:projA").unwrap(),
            "never overwrites"
        );
        assert!(
            !b.restore_account(&meta, Some(&secrets), "pack:other")
                .unwrap(),
            "another source never adds"
        );
        assert_eq!(b.password("alice").unwrap(), b"pw1");
        assert_eq!(b.account_get("alice").unwrap().source, "pack:projA");
        assert_eq!(
            b.otp_code("alice", None, 59, 0).unwrap(),
            a.otp_code("alice", None, 59, 0).unwrap()
        );
        let (pa, pb) = (
            a.passkey_ls(Some("alice"), None).unwrap(),
            b.passkey_ls(Some("alice"), None).unwrap(),
        );
        assert_eq!(
            (pa[0].credential_id.clone(), pa[0].private_key_pkcs8.clone()),
            (pb[0].credential_id.clone(), pb[0].private_key_pkcs8.clone())
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn account_meta_works_on_sealed_vault_without_key() {
        let base = std::env::temp_dir().join(format!("kv-bundle-sealed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let v = Vault::open(&base).unwrap();
        v.account_new(&Account {
            name: "alice".into(),
            role: "admin".into(),
            ..Account::default()
        })
        .unwrap();
        v.secret_set(Some("alice"), "password", "password", b"pw1", &json!({}))
            .unwrap();
        v.otp_add(
            "alice",
            "default",
            &OtpSpec {
                secret: b"12345678901234567890".to_vec(),
                ..OtpSpec::default()
            },
        )
        .unwrap();
        v.passkey_new(&NewPasskey {
            account: "alice".into(),
            rp_id: "t.com".into(),
            ..NewPasskey::default()
        })
        .unwrap();
        let key_path = v.seal().unwrap().unwrap();
        drop(v);
        std::fs::remove_file(&key_path).unwrap();

        let locked = Vault::open(&base).unwrap();
        let meta = locked.account_meta("alice").unwrap();
        assert_eq!(meta.account.name, "alice");
        assert_eq!(meta.secret_labels, [("password".into(), "password".into())]);
        assert_eq!(meta.otp_labels, ["default"]);
        assert_eq!(meta.passkeys.len(), 1);
        assert_eq!(meta.passkeys[0].rp_id, "t.com");
        assert!(meta.passkeys[0].private_key_pkcs8.is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }
}

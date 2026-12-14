//! `{{kind:arg}}` placeholders expanded at send time: `{{acct:NAME.FIELD}}`,
//! `{{secret:LABEL}}` (or `{{secret:ACCOUNT/LABEL}}`), and whatever other kinds the caller's
//! resolver knows (`{{oast}}`, `{{mail:BOX}}`). Unknown kinds are left untouched.

use std::sync::LazyLock;
#[cfg(feature = "store")]
use std::time::{SystemTime, UNIX_EPOCH};

use regex::Regex;

#[cfg(feature = "store")]
use crate::{Vault, VaultError};

/// The masked display form of a secret.
pub fn mask(kind: &str, value: &[u8]) -> String {
    kage_view::mask_secret(kind, value)
}

static PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\{([a-z]+)(?::([^{}\s]+))?\}\}").expect("valid literal regex"));

/// One resolved placeholder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub value: String,
    /// Masked in views of the session that sent it.
    pub secret: bool,
    pub masked: String,
}

impl Resolved {
    pub fn plain(value: impl Into<String>) -> Self {
        Self {
            value: value.into(),
            secret: false,
            masked: String::new(),
        }
    }

    pub fn secret(kind: &str, value: impl Into<String>) -> Self {
        let value = value.into();
        Self {
            masked: mask(kind, value.as_bytes()),
            value,
            secret: true,
        }
    }
}

/// The result of expanding a text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Expansion {
    pub text: String,
    /// Secret values inserted, with their masked form.
    pub secrets: Vec<(String, String)>,
    /// `kind:arg` of every placeholder expanded.
    pub used: Vec<String>,
}

/// Every placeholder written in `text` (`{{kind}}` / `{{kind:arg}}`), as written.
pub fn placeholders(text: &str) -> impl Iterator<Item = &str> {
    PLACEHOLDER.find_iter(text).map(|m| m.as_str())
}

/// Expands placeholders in `text`; `resolve(kind, arg)` returns `None` for kinds it does not
/// know (left as written) and `Some(Err)` for a known kind that failed.
pub fn expand(
    text: &str,
    mut resolve: impl FnMut(&str, &str) -> Option<Result<Resolved, String>>,
) -> Result<Expansion, String> {
    if !text.contains("{{") {
        return Ok(Expansion {
            text: text.to_owned(),
            ..Expansion::default()
        });
    }
    let mut out = Expansion::default();
    let mut last = 0;
    for c in PLACEHOLDER.captures_iter(text) {
        let m = c.get(0).expect("group 0 always matches");
        let kind = &c[1];
        let arg = c.get(2).map_or("", |a| a.as_str());
        let Some(r) = resolve(kind, arg) else {
            continue;
        };
        let r = r.map_err(|e| {
            format!(
                "{{{{{kind}{}}}}}: {e}",
                if arg.is_empty() {
                    String::new()
                } else {
                    format!(":{arg}")
                }
            )
        })?;
        out.text.push_str(&text[last..m.start()]);
        out.text.push_str(&r.value);
        last = m.end();
        if r.secret && !r.value.is_empty() {
            out.secrets.push((r.value, r.masked));
        }
        out.used.push(if arg.is_empty() {
            kind.to_owned()
        } else {
            format!("{kind}:{arg}")
        });
    }
    out.text.push_str(&text[last..]);
    Ok(out)
}

#[cfg(feature = "store")]
fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

#[cfg(feature = "store")]
impl Vault {
    /// Resolves `acct:NAME.FIELD` and `secret:[ACCOUNT/]LABEL`; `None` for other kinds.
    ///
    /// Fields: `user` (`username`), `email`, `name`, `display_name`, `role`, `tenant`,
    /// `target`, `password`, `totp` (`totp+1`, `totp-1` for neighbouring windows), `hotp`
    /// (advances the counter), `recovery` (the next unused code, marked used).
    pub fn resolve(&self, kind: &str, arg: &str) -> Option<Result<Resolved, String>> {
        self.resolve_vault(kind, arg)
            .map(|r| r.map_err(|e| e.to_string()))
    }

    /// Like [`Self::resolve`], preserving typed [`VaultError`] failures.
    pub fn resolve_vault(&self, kind: &str, arg: &str) -> Option<Result<Resolved, VaultError>> {
        self.resolve_vault_kind(kind, arg, None)
    }

    /// Like [`Self::resolve_vault`], pinning `secret:` lookups to `secret_kind` when provided so
    /// duplicate-label secrets across kinds disambiguate cleanly.
    pub fn resolve_vault_kind(
        &self,
        kind: &str,
        arg: &str,
        secret_kind: Option<&str>,
    ) -> Option<Result<Resolved, VaultError>> {
        match kind {
            "acct" => Some((|| {
                let (name, field) = arg
                    .rsplit_once('.')
                    .ok_or_else(|| VaultError::Invalid("want acct:NAME.FIELD".to_owned()))?;
                let a = self.account_get(name)?;
                Ok(match field {
                    "user" | "username" => Resolved::plain(a.username),
                    "email" => Resolved::plain(a.email),
                    "name" => Resolved::plain(a.name),
                    "display_name" => Resolved::plain(a.display_name),
                    "role" => Resolved::plain(a.role),
                    "tenant" => Resolved::plain(a.tenant),
                    "target" => Resolved::plain(a.target),
                    "password" => {
                        Resolved::secret("password", String::from_utf8_lossy(&self.password(name)?))
                    }
                    "hotp" => Resolved::plain(self.hotp_next(name, None)?.0),
                    "recovery" => Resolved::secret("recovery_code", self.recovery_next(name)?),
                    f if f == "totp" || f.starts_with("totp+") || f.starts_with("totp-") => {
                        let window: i64 = match &f[4..] {
                            "" => 0,
                            w => w
                                .parse()
                                .map_err(|_| VaultError::Invalid(format!("bad window in {f}")))?,
                        };
                        Resolved::plain(self.otp_code(name, None, unix_now(), window)?)
                    }
                    other => {
                        return Err(VaultError::Invalid(format!(
                            "unknown account field {other:?}"
                        )));
                    }
                })
            })()),
            "secret" => Some((|| {
                let (account, label) = match arg.split_once('/') {
                    Some((a, l)) => (Some(a), l),
                    None => (None, arg),
                };
                let (info, value) = self.secret_get(account, secret_kind, label)?;
                Ok(Resolved::secret(
                    &info.kind,
                    String::from_utf8_lossy(&value),
                ))
            })()),
            _ => None,
        }
    }
}

#[cfg(all(test, feature = "store"))]
mod tests {
    use super::*;
    use crate::otpauth::OtpSpec;
    use crate::store::Account;

    #[test]
    fn expands_accounts_secrets_and_leaves_unknown() {
        let d = std::env::temp_dir().join(format!("kage-vault-tpl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let v = Vault::open(&d).unwrap();
        v.account_new(&Account {
            name: "alice".into(),
            username: "al".into(),
            ..Account::default()
        })
        .unwrap();
        v.secret_set(
            Some("alice"),
            "password",
            "password",
            b"Pa55word!",
            &serde_json::json!({}),
        )
        .unwrap();
        v.secret_set(
            None,
            "api_key",
            "stripe",
            b"sk_live_x",
            &serde_json::json!({}),
        )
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
        let e = expand(
            "u={{acct:alice.user}}&p={{acct:alice.password}}&k={{secret:stripe}}&o={{acct:alice.totp}}&x={{oast}}",
            |k, a| v.resolve(k, a),
        )
        .unwrap();
        assert!(e.text.starts_with("u=al&p=Pa55word!&k=sk_live_x&o="));
        assert!(e.text.ends_with("&x={{oast}}"));
        assert_eq!(e.secrets.len(), 2);
        assert!(e.secrets.iter().all(|(v, m)| !m.contains(v.as_str())));
        assert!(expand("{{acct:nobody.user}}", |k, a| v.resolve(k, a)).is_err());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn resolve_vault_preserves_typed_errors() {
        let d = std::env::temp_dir().join(format!("kage-vault-tpl-err-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let v = Vault::open(&d).unwrap();
        v.account_new(&Account {
            name: "alice".into(),
            username: "al".into(),
            ..Account::default()
        })
        .unwrap();
        v.secret_set(
            Some("alice"),
            "password",
            "password",
            b"Pa55word!",
            &serde_json::json!({}),
        )
        .unwrap();

        assert!(v.resolve_vault("oast", "").is_none());
        assert!(matches!(
            v.resolve_vault("acct", "missing_dot"),
            Some(Err(VaultError::Invalid(_)))
        ));
        assert!(matches!(
            v.resolve_vault("acct", "nobody.user"),
            Some(Err(VaultError::NotFound(_)))
        ));
        assert!(matches!(
            v.resolve_vault("acct", "alice.nope"),
            Some(Err(VaultError::Invalid(_)))
        ));
        assert!(matches!(
            v.resolve_vault("acct", "alice.totp+abc"),
            Some(Err(VaultError::Invalid(_)))
        ));
        assert!(matches!(
            v.resolve_vault("secret", "missing"),
            Some(Err(VaultError::NotFound(_)))
        ));

        let key = v.seal().unwrap().unwrap();
        drop(v);
        std::fs::remove_file(key).unwrap();
        let locked = Vault::open(&d).unwrap();
        assert!(matches!(
            locked.resolve_vault("acct", "alice.password"),
            Some(Err(VaultError::Sealed))
        ));
        std::fs::remove_dir_all(d).unwrap();
    }
}

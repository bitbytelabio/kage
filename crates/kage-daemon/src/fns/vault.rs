//! `account.*`, `secret.*`, `otp.*`, `vault.*` and `passkey.*`: the account vault.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_vault::otp::{self, Algorithm};
use kage_vault::otpauth::{self, OtpKind, OtpSpec};
use kage_vault::passkey::{self, Alg, Ceremony, Counter, NewPasskey};
use kage_vault::{
    Account, AccountFilter, AccountPatch, PasskeyRecord, Vault, VaultError, gen_password, mask,
};
use serde_json::{Value, json};

use super::blocking;
use crate::daemon::{Cx, Daemon};
use crate::util::now;

pub(crate) fn vault_err(e: VaultError) -> CallError {
    match e {
        VaultError::NotFound(m) => {
            // The names in it are the user's: only what it starts with says what is missing.
            let hint = if m.starts_with("account ") {
                "kage account ls, or create it with kage account new NAME"
            } else if m.starts_with("secret ") {
                "kage secret ls"
            } else if m.starts_with("passkey ") {
                "kage passkey ls"
            } else if m.starts_with("OTP seed ") || m.starts_with("HOTP seed ") {
                "kage account otp add NAME --secret BASE32"
            } else {
                "kage account ls / kage secret ls / kage passkey ls"
            };
            CallError::not_found(format!("{m} not found")).with_hint(hint)
        }
        VaultError::Exists(m) => {
            let hint = if m.contains("account") {
                "update with kage account set NAME or delete with kage account rm NAME"
            } else {
                ""
            };
            CallError::new("exists", format!("{m} already exists"), 2).with_hint(hint)
        }
        VaultError::Invalid(m) => CallError::usage(m),
        VaultError::Sealed => CallError::new("vault_sealed", VaultError::Sealed.to_string(), 9)
            .with_hint(
                "export KAGE_VAULT_KEY=<hex> before kaged starts, or restore _vault/vault.key",
            ),
        other => CallError::runtime(other.to_string()),
    }
}

/// A vault value as a function result: plaintext inside scripts (wrapped as a `Secret`, which
/// never prints), masked for `Call` unless revealed.
fn secret_value(cx: &Cx, kind: &str, reference: &str, value: &[u8], reveal: bool) -> Value {
    let masked = mask(kind, value);
    let plain = String::from_utf8_lossy(value).into_owned();
    if cx.exec {
        // Anything the script outputs or sends is masked by it, even when the vault's own mask
        // table skips short values.
        cx.s.remember_secrets(&[(plain.clone(), masked.clone())]);
        json!({"$secret": {"masked": masked, "value": plain, "ref": reference, "kind": kind}})
    } else if reveal {
        json!(plain)
    } else {
        json!(masked)
    }
}

/// Records a reveal (audit row + `vault-reveal` event).
pub(crate) fn audit_reveal(cx: &Cx, object: &str) {
    let _ = cx.d.vault.audit(&cx.s.id, "reveal", object, true);
    cx.d.events.emit(
        "vault-reveal",
        &cx.s.id,
        &format!("{object} session={}", cx.s.id),
        json!({"object": object}),
    );
}

fn wants_reveal(cx: &Cx, a: &Args<'_>) -> Result<bool, CallError> {
    Ok(a.bool("reveal")? || cx.s.reveal_always())
}

fn account_json(v: &Vault, a: &Account) -> Value {
    let mut out = serde_json::to_value(a).unwrap_or_default();
    out["handle"] = json!(format!("kage://acct/{}", a.name));
    if let Ok(secrets) = v.secret_ls(Some(&a.name)) {
        out["secrets"] = json!(
            secrets
                .iter()
                .map(|s| {
                    let mut o = json!({"kind": s.kind, "label": s.label, "value": s.masked});
                    if s.kind == "recovery_code" {
                        o["used"] = s.meta.get("used").cloned().unwrap_or(json!(false));
                    }
                    o
                })
                .collect::<Vec<_>>()
        );
    }
    if let Ok(spec) = v.otp_meta(&a.name, None) {
        out["otp"] = json!({"kind": spec.kind.as_str(), "algorithm": spec.algorithm.as_str(), "digits": spec.digits, "period": spec.period, "counter": spec.counter, "issuer": spec.issuer});
    }
    if let Ok(pks) = v.passkey_ls_meta(Some(&a.name), None) {
        out["passkeys"] = json!(pks.iter().map(passkey_summary).collect::<Vec<_>>());
    }
    out
}

fn passkey_summary(p: &PasskeyRecord) -> Value {
    json!({
        "handle": format!("kage://acct/{}/passkey/{}", p.account, p.id),
        "id": p.id,
        "rp": p.rp_id,
        "alg": p.alg,
        "credential_id": STANDARD.encode(&p.credential_id),
        "sign_count": p.sign_count,
        "be": p.be,
        "bs": p.bs,
        "discoverable": p.discoverable,
        "origin": p.origin,
    })
}

fn patch_of(a: &Args<'_>) -> AccountPatch {
    AccountPatch {
        target: a.text("target"),
        username: a.text("user"),
        email: a.text("email"),
        display_name: a.text("display_name"),
        role: a.text("role"),
        tenant: a.text("tenant"),
        status: a.text("status"),
        mailbox: a.text("mailbox"),
        browser_profile: a.text("profile"),
        persona: a.text("persona"),
        notes: a.text("notes"),
        tags: a.get("tags").map(|_| a.strings("tags")),
    }
}

/// Largest `--qr` image file.
const MAX_QR_IMAGE: u64 = 4 << 20;
/// Largest SATO CSV export.
const MAX_SATO_CSV: u64 = 64 << 20;
/// Largest SATO `secret.key` file.
const MAX_KEY_FILE: u64 = 4096;

/// OTP spec from `uri`, `qr` (base64 image or a file in the project), or `secret` + parameters.
fn otp_spec(d: &Daemon, a: &Args<'_>) -> Result<OtpSpec, CallError> {
    let mut spec = if let Some(uri) = a.str("uri") {
        otpauth::parse(&uri).map_err(|e| {
            CallError::usage(e.to_string())
                .with_hint("expected otpauth://totp|hotp/...?secret=BASE32")
        })?
    } else if let Some(qr) = a.str("qr") {
        let bytes = match crate::confine::read_file_or_text(d, &qr, MAX_QR_IMAGE, "qr")? {
            Some(b) => b,
            None => STANDARD.decode(qr.trim()).map_err(|_| {
                CallError::usage("qr: a file in the project or base64 image bytes")
                    .with_hint("pass a project file path (<= 4 MiB) or base64 image bytes")
            })?,
        };
        let found = otpauth::qr_decode(&bytes).map_err(|e| {
            CallError::usage(e.to_string())
                .with_hint("pass a readable QR image file or base64 bytes")
        })?;
        let uri = found
            .iter()
            .find(|c| c.starts_with("otpauth://"))
            .ok_or_else(|| {
                CallError::usage(format!(
                    "the QR code is not an otpauth:// URI: {:?}",
                    found.first()
                ))
                .with_hint("pass a QR image encoding an otpauth:// URI, or pass secret")
            })?;
        otpauth::parse(uri).map_err(|e| {
            CallError::usage(e.to_string())
                .with_hint("expected otpauth://totp|hotp/...?secret=BASE32")
        })?
    } else {
        let s = a
            .req_str("secret")
            .map_err(|e| e.with_hint("pass uri, qr or secret"))?;
        OtpSpec {
            secret: otp::base32_decode(&s)
                .filter(|k| !k.is_empty())
                .ok_or_else(|| {
                    CallError::usage("secret is not base32")
                        .with_hint("use RFC 4648 base32 (A-Z, 2-7)")
                })?,
            ..OtpSpec::default()
        }
    };
    apply_otp_params(
        a,
        &mut spec,
        a.get("uri").is_some() || a.get("qr").is_some(),
    )?;
    Ok(spec)
}

fn apply_otp_params(a: &Args<'_>, s: &mut OtpSpec, apply_secret: bool) -> Result<(), CallError> {
    if let Some(k) = a.str("kind") {
        s.kind = OtpKind::parse(&k).ok_or_else(|| {
            CallError::usage("kind: totp, hotp or steam")
                .with_hint("set kind to totp, hotp or steam")
        })?;
    }
    if let Some(al) = a.str("algorithm") {
        s.algorithm = Algorithm::parse(&al).ok_or_else(|| {
            CallError::usage("algorithm: SHA1, SHA256 or SHA512")
                .with_hint("set algorithm to SHA1, SHA256 or SHA512")
        })?;
    }
    if let Some(d) = a.i64("digits")? {
        s.digits = u32::try_from(d.clamp(1, 10)).unwrap_or(6);
    }
    if let Some(p) = a.i64("period")? {
        s.period = u64::try_from(p.max(1)).unwrap_or(30);
    }
    if let Some(t) = a.i64("t0")? {
        s.t0 = t;
    }
    if let Some(c) = a.i64("counter")? {
        s.counter = u64::try_from(c.max(0)).unwrap_or(0);
    }
    if apply_secret && a.get("secret").is_some() {
        let sec = a.str("secret").unwrap_or_default();
        s.secret = otp::base32_decode(&sec)
            .filter(|k| !k.is_empty())
            .ok_or_else(|| {
                CallError::usage("secret is not base32").with_hint("use RFC 4648 base32 (A-Z, 2-7)")
            })?;
    }
    Ok(())
}

/// Derives a valid browser profile name (`[A-Za-z0-9._-]`, <= 64 chars) from an account name.
fn sanitize_profile_name(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    if out.len() > 64 {
        out.truncate(64);
    }
    out
}

/// Bytes from hex, base64url or base64.
fn bytes_arg(a: &Args<'_>, k: &str) -> Result<Option<Vec<u8>>, CallError> {
    let Some(s) = a.str(k) else { return Ok(None) };
    let s = s.trim();
    if let Some(h) = s.strip_prefix("hex:") {
        return hex::decode(h).map(Some).map_err(|_| {
            CallError::usage(format!("{k}: bad hex"))
                .with_hint("use even-length hex (optionally prefixed with hex:) or base64url")
        });
    }
    if s.len() % 2 == 0 && s.bytes().all(|b| b.is_ascii_hexdigit()) && s.len() >= 32 {
        return hex::decode(s).map(Some).map_err(|_| {
            CallError::usage(format!("{k}: bad hex"))
                .with_hint("use even-length hex (optionally prefixed with hex:) or base64url")
        });
    }
    passkey::decode_b64(s).map(Some).map_err(|_| {
        CallError::usage(format!("{k}: hex (hex:…) or base64url"))
            .with_hint("pass hex:..., >= 32 hex chars, or base64url")
    })
}

/// A passkey by id, `kage://acct/<name>/passkey/<id>`, or account (+ `rp`).
fn find_passkey(v: &Vault, a: &Args<'_>, key: &str) -> Result<PasskeyRecord, CallError> {
    let raw = a.req_str(key)?;
    if let Ok(id) = raw.parse::<i64>() {
        return v.passkey_get(id).map_err(vault_err);
    }
    if let Some(rest) = raw.strip_prefix("kage://acct/")
        && let Some((_, id)) = rest.split_once("/passkey/")
    {
        let id: i64 = id.parse().map_err(|_| {
            CallError::usage("bad passkey handle")
                .with_hint("use a numeric id, kage://acct/NAME/passkey/ID, or account (+ rp)")
        })?;
        return v.passkey_get(id).map_err(vault_err);
    }
    let rp = a.str("rp");
    v.passkey_ls(Some(&raw), rp.as_deref())
        .map_err(vault_err)?
        .into_iter()
        .last()
        .ok_or_else(|| {
            CallError::not_found(format!(
                "no passkey of {raw}{}",
                rp.map(|r| format!(" for {r}")).unwrap_or_default()
            ))
            .with_hint("kage passkey ls")
        })
}

fn ceremony(a: &Args<'_>) -> Result<Ceremony, CallError> {
    let challenge = match a.str("challenge") {
        Some(c) => passkey::decode_b64(&c).map_err(|_| {
            CallError::usage("challenge: base64url")
                .with_hint("pass the RP's challenge encoded as base64url")
        })?,
        None => {
            return Err(CallError::usage(
                "missing argument `challenge` (base64url, from the RP's options)",
            )
            .with_hint("pass challenge from the RP's WebAuthn options (base64url)"));
        }
    };
    Ok(Ceremony {
        origin: a.str("origin").ok_or_else(|| {
            CallError::usage("missing argument `origin` (e.g. https://t.com)")
                .with_hint("pass origin: \"https://t.com\"")
        })?,
        challenge,
        flags: a
            .str("flags")
            .map(|f| passkey::parse_flags(&f))
            .transpose()
            .map_err(vault_err)?,
        rp_id_hash: bytes_arg(a, "rp_id_hash")?,
        client_data: a.str("client_data"),
        typ: a.str("type"),
        cross_origin: a.bool("cross_origin")?,
        top_origin: a.str("top_origin"),
        counter: a
            .str("counter")
            .map(|c| Counter::parse(&c))
            .transpose()
            .map_err(vault_err)?,
        attestation: a.str("attestation"),
        user_handle: bytes_arg(a, "user_handle")?,
    })
}

#[allow(clippy::too_many_lines)]
pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("account.new", Effect::Mutates)
            .vaults_secrets()
            .doc("Creates a test account with masked secrets and optional links to a mailbox and browser profile. Returns the account summary with `handle`.")
            .arg("name", "string", "account name (letters, digits, - _ . @)")
            .returns("map")
            .example(r#"account.new("alice", #{target: "t.com", email: "alice@t.com", gen_password: 24, role: "admin", tenant: "a"})"#)
            .opts(&[
                ("target", "string", "origin or domain"),
                ("user", "string", "username"),
                ("email", "string", "email (defaults to mailbox address when omitted)"),
                ("display_name", "string", "display name"),
                ("role", "string", "role (authz matrix)"),
                ("tenant", "string", "tenant (authz matrix)"),
                ("password", "string", "password to store"),
                ("gen_password", "int", "generate a password of this length (clamped to 4..256)"),
                ("mailbox", "string", "existing mailbox id, or \"new\" to create one"),
                ("profile", "string", "existing profile name, or \"new\" to create one"),
                ("persona", "string", "persona key"),
                ("notes", "string", "notes"),
                ("tags", "array", "tags"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("account.new", &v);
            let name = a.req_str("name")?.trim().to_owned();
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
            {
                return Err(CallError::usage("account name: letters, digits, - _ . @")
                    .with_hint("e.g. alice or alice@t.com"));
            }
            let pw = match (a.str("password"), a.i64("gen_password")?) {
                (Some(p), _) => Some(p),
                (None, Some(n)) => {
                    let len = usize::try_from(n).ok().filter(|&l| l > 0).ok_or_else(|| {
                        CallError::usage("gen_password must be a positive length")
                            .with_hint("pass gen_password: 24 (clamped to 4..256)")
                    })?;
                    Some(gen_password(len).map_err(vault_err)?)
                }
                _ => None,
            };
            let mailbox_arg = a.str_or("mailbox", "");
            let profile_arg = a.str_or("profile", "");
            let want_new_mailbox = mailbox_arg == "new";
            let want_new_profile = profile_arg == "new";
            let pname = want_new_profile.then(|| sanitize_profile_name(&name));
            let cx2 = cx.clone();
            let v2 = v.clone();
            let name_create = name.clone();
            let pname_check = pname.clone();
            let initial_mailbox = if want_new_mailbox {
                String::new()
            } else {
                mailbox_arg
            };
            let initial_profile = if want_new_profile {
                String::new()
            } else {
                profile_arg
            };
            let mut out = blocking(cx2, move |cx| {
                // Upfront validation: account uniqueness, vault unsealed if password given, and
                // derived profile name unused if `profile == "new"`.
                if cx.d.vault.account_get(&name_create).is_ok() {
                    return Err(CallError::new(
                        "exists",
                        format!("account {name_create} already exists"),
                        2,
                    )
                    .with_hint(format!(
                        "update with kage account set {name_create} or delete with kage account rm {name_create}"
                    )));
                }
                if pw.is_some() {
                    let st = cx.d.vault.status().map_err(vault_err)?;
                    if st.sealed && !st.key_loaded {
                        return Err(vault_err(VaultError::Sealed));
                    }
                }
                if let Some(pn) = &pname_check
                    && super::browser::profile_of(&cx.d, pn).is_ok()
                {
                    return Err(CallError::new(
                        "exists",
                        format!("profile {pn} exists"),
                        2,
                    )
                    .with_hint(format!(
                        "link it with profile: \"{pn}\", or remove it with kage browser rm {pn}"
                    )));
                }
                let a = Args::new("account.new", &v2);
                let p = patch_of(&a);
                let acct = Account {
                    name: name_create.clone(),
                    target: p.target.unwrap_or_default(),
                    username: p.username.unwrap_or_default(),
                    email: p.email.unwrap_or_default(),
                    display_name: p.display_name.unwrap_or_default(),
                    role: p.role.unwrap_or_default(),
                    tenant: p.tenant.unwrap_or_default(),
                    mailbox: initial_mailbox.clone(),
                    browser_profile: initial_profile,
                    persona: p.persona.unwrap_or_default(),
                    notes: p.notes.unwrap_or_default(),
                    tags: p.tags.unwrap_or_default(),
                    source: "agent".to_owned(),
                    ..Account::default()
                };
                let mut acct = cx.d.vault.account_new(&acct).map_err(vault_err)?;
                if !initial_mailbox.is_empty()
                    && acct.email.is_empty()
                    && let Ok(addr) = cx.d.state.conn().query_row(
                        "SELECT address FROM mail_boxes WHERE id=?",
                        rusqlite::params![initial_mailbox],
                        |r| r.get::<_, String>(0),
                    )
                {
                    match cx.d.vault.account_set(
                        &name_create,
                        &AccountPatch {
                            email: Some(addr),
                            ..AccountPatch::default()
                        },
                    ) {
                        Ok(updated) => acct = updated,
                        Err(e) => {
                            let _ = cx.d.vault.account_rm(&name_create);
                            return Err(vault_err(e));
                        }
                    }
                }
                if let Some(pw) = pw
                    && let Err(e) = cx.d.vault.secret_set(
                        Some(&name_create),
                        "password",
                        "password",
                        pw.as_bytes(),
                        &json!({}),
                    )
                {
                    let _ = cx.d.vault.account_rm(&name_create);
                    return Err(vault_err(e));
                }
                Ok(account_json(&cx.d.vault, &acct))
            })
            .await?;
            let mut created_box: Option<String> = None;
            if want_new_mailbox {
                match cx
                    .d
                    .registry()
                    .call(cx.clone(), "mail.new", json!({"label": name, "account": name}))
                    .await
                {
                    Ok(r) => {
                        created_box = r["box"].as_str().map(str::to_owned);
                    }
                    Err(e) => {
                        let d = std::sync::Arc::clone(&cx.d);
                        let n = name.clone();
                        let _ = tokio::task::spawn_blocking(move || d.vault.account_rm(&n)).await;
                        return Err(e);
                    }
                }
            }
            if let Some(pn) = pname
                && let Err(e) = cx
                    .d
                    .registry()
                    .call(cx.clone(), "browser.new", json!({"name": pn, "account": name}))
                    .await
            {
                // The mailbox made for the account goes too (on fumi as well).
                if let Some(bx) = created_box {
                    let reg = cx.d.registry();
                    if reg.call(cx.clone(), "mail.rm", json!({"box": bx})).await.is_err() {
                        let _ = reg
                            .call(cx.clone(), "mail.rm", json!({"box": bx, "local": true}))
                            .await;
                    }
                }
                let d = std::sync::Arc::clone(&cx.d);
                let n = name.clone();
                let _ = tokio::task::spawn_blocking(move || d.vault.account_rm(&n)).await;
                return Err(e);
            }
            if want_new_mailbox || want_new_profile {
                let cx2 = cx.clone();
                let n = name.clone();
                out = blocking(cx2, move |cx| {
                    let acct = cx.d.vault.account_get(&n).map_err(vault_err)?;
                    Ok(account_json(&cx.d.vault, &acct))
                })
                .await?;
            }
            Ok(out)
        },
    );
    r.register(
        FnDesc::new("account.ls", Effect::Reads)
            .doc("Lists accounts (masked), optionally filtered by tenant, role or target. Returns {items}.")
            .returns("map")
            .example(r#"account.ls(#{tenant: "a", role: "admin"}).items"#)
            .opts(&[("tenant", "string", "exact tenant"), ("role", "string", "exact role"), ("target", "string", "target substring")]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("account.ls", &v);
                let list = cx
                    .d
                    .vault
                    .account_ls(&AccountFilter { tenant: a.str("tenant"), role: a.str("role"), target: a.str("target") })
                    .map_err(vault_err)?;
                Ok(json!({"items": list.iter().map(|x| json!({"name": x.name, "target": x.target, "user": x.username, "email": x.email, "role": x.role, "tenant": x.tenant, "mailbox": x.mailbox, "profile": x.browser_profile, "persona": x.persona})).collect::<Vec<_>>()}))
            })
        },
    );
    r.register(
        FnDesc::new("account.get", Effect::Reads)
            .doc("Shows one account with masked secrets, OTP parameters and passkeys. In scripts `.password` is a Secret (sent plaintext, printed masked).")
            .arg("name", "string", "account name or kage://acct/ handle")
            .returns("map")
            .example(r#"account.get("alice").email"#)
            .returns_secrets(),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("account.get", &v);
                let name = a.req_str("name")?.trim_start_matches("kage://acct/").split('/').next().unwrap_or_default().to_owned();
                let acct = cx.d.vault.account_get(&name).map_err(vault_err)?;
                let mut out = account_json(&cx.d.vault, &acct);
                if cx.exec
                    && let Ok(pw) = cx.d.vault.password(&name)
                {
                    out["password"] = secret_value(&cx, "password", &format!("acct:{name}.password"), &pw, false);
                }
                Ok(out)
            })
        },
    );
    r.register(
        FnDesc::new("account.set", Effect::Mutates)
            .vaults_secrets()
            .idempotent()
            .doc("Updates account fields; `password` replaces the stored password. Empty string clears a text field; returns the updated account.")
            .arg("name", "string", "account name")
            .returns("map")
            .example(r#"account.set("alice", #{role: "user", tenant: "b"})"#)
            .opts(&[
                ("target", "string", "origin or domain"),
                ("user", "string", "username"),
                ("email", "string", "email address"),
                ("display_name", "string", "display name"),
                ("role", "string", "role (authz matrix)"),
                ("tenant", "string", "tenant (authz matrix)"),
                ("status", "string", "account status"),
                ("mailbox", "string", "mailbox id"),
                ("profile", "string", "browser profile name"),
                ("persona", "string", "persona key"),
                ("notes", "string", "notes"),
                ("tags", "array", "tag list"),
                ("password", "string", "new password"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("account.set", &v);
                let name = a.req_str("name")?;
                let acct =
                    cx.d.vault
                        .account_set(&name, &patch_of(&a))
                        .map_err(vault_err)?;
                if let Some(pw) = a.str("password") {
                    cx.d.vault
                        .secret_set(
                            Some(&name),
                            "password",
                            "password",
                            pw.as_bytes(),
                            &json!({}),
                        )
                        .map_err(vault_err)?;
                }
                Ok(account_json(&cx.d.vault, &acct))
            })
        },
    );
    r.register(
        FnDesc::new("account.rm", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Deletes an account with its secrets, OTP seeds and passkeys. Returns {removed}.")
            .arg("name", "string", "account name")
            .returns("map")
            .example(r#"account.rm("alice")"#),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("account.rm", &v);
                let name = a.req_str("name")?;
                cx.d.vault.account_rm(&name).map_err(vault_err)?;
                let _ = cx.d.vault.audit(&cx.s.id, "account-rm", &name, false);
                Ok(json!({"removed": name}))
            })
        },
    );
    r.register(
        FnDesc::new("account.reveal", Effect::Mutates)
            .doc("Reveals the plaintext of an account secret (audited). Returns {account, field, kind, value}.")
            .arg("name", "string", "account name")
            .arg("field", "string", "password or secret label")
            .returns("map")
            .example(r#"account.reveal("alice", "password").value"#)
            .opts(&[("kind", "string", "secret kind (disambiguates duplicate labels)")]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("account.reveal", &v);
                let name = a.req_str("name")?;
                let field = a.str_or("field", "password");
                let kind = a.str("kind");
                let (info, value) = cx
                    .d
                    .vault
                    .secret_get(Some(&name), kind.as_deref(), &field)
                    .map_err(vault_err)?;
                cx.d.vault.mark_revealed(info.id).map_err(vault_err)?;
                audit_reveal(&cx, &format!("kage://acct/{name}/secret/{field}"));
                Ok(json!({"account": name, "field": field, "kind": info.kind, "value": String::from_utf8_lossy(&value)}))
            })
        },
    );
    r.register(
        FnDesc::new("account.otp_add", Effect::Mutates)
            .vaults_secrets()
            .doc("Enrols an OTP seed from an otpauth:// URI, QR image or base32 secret. Explicit parameters override URI/QR values; returns metadata with masked secret.")
            .arg("name", "string", "account name")
            .returns("map")
            .example(r#"account.otp_add("alice", #{secret: "AAAQEAYEAUDAOCAJ", period: 30})"#)
            .opts(&[
                ("uri", "string", "otpauth:// URI"),
                ("qr", "file_or_text", "QR image file (<= 4 MiB) or base64 bytes"),
                ("secret", "string", "RFC 4648 base32 secret"),
                ("kind", "string", "totp (default), hotp or steam"),
                ("algorithm", "string", "SHA1 (default), SHA256 or SHA512 (hyphens allowed)"),
                ("digits", "int", "1..10 (default 6, clamped)"),
                ("period", "int", "TOTP period in seconds (default 30, min 1)"),
                ("t0", "int", "TOTP epoch in seconds (default 0)"),
                ("counter", "int", "HOTP counter (default 0)"),
                ("label", "string", "seed label (default `default`)"),
            ])
            .enum_values("kind", &["totp", "hotp", "steam"])
            .enum_values("algorithm", &["SHA1", "SHA256", "SHA512", "SHA-1", "SHA-256", "SHA-512"]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("account.otp_add", &v);
                let name = a.req_str("name")?;
                let spec = otp_spec(&cx.d, &a)?;
                cx.d.vault.otp_add(&name, &a.str_or("label", "default"), &spec).map_err(vault_err)?;
                Ok(json!({"account": name, "kind": spec.kind.as_str(), "algorithm": spec.algorithm.as_str(), "digits": spec.digits, "period": spec.period, "counter": spec.counter, "issuer": spec.issuer, "secret": mask("otp_seed", &spec.secret)}))
            })
        },
    );
    r.register(
        FnDesc::new("account.totp", Effect::Mutates)
            .doc("Returns an account's current OTP code ({code, kind, valid_for, counter}). `valid_for` is seconds left in the period; for HOTP, reads without advancing (use account.hotp).")
            .arg("name", "string", "account name")
            .returns("map")
            .example(r#"account.totp("alice", #{window: 0}).code"#)
            .opts(&[("at", "int", "unix timestamp in seconds (default now)"), ("window", "int", "periods to shift (default 0)"), ("label", "string", "seed label")]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("account.totp", &v);
                let name = a.req_str("name")?;
                let at = a.i64_or("at", now())?;
                let spec = cx.d.vault.otp_get(&name, a.str("label").as_deref()).map_err(vault_err)?;
                let code = cx.d.vault.otp_code(&name, a.str("label").as_deref(), at, a.i64_or("window", 0)?).map_err(vault_err)?;
                let period = i64::try_from(spec.period.max(1)).unwrap_or(30);
                let valid_for = period - at.saturating_sub(spec.t0).rem_euclid(period);
                Ok(json!({"code": code, "kind": spec.kind.as_str(), "valid_for": valid_for, "counter": spec.counter}))
            })
        },
    );
    r.register(
        FnDesc::new("account.hotp", Effect::Mutates)
            .doc("Returns the HOTP code for the stored counter and advances the counter. Returns {code, counter}.")
            .arg("name", "string", "account name")
            .returns("map")
            .example(r#"account.hotp("alice", #{label: "default"}).code"#)
            .opts(&[(
                "label",
                "string",
                "HOTP seed label (default: the account's only one)",
            )]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("account.hotp", &v);
                let name = a.req_str("name")?;
                let (code, counter) =
                    cx.d.vault
                        .hotp_next(&name, a.str("label").as_deref())
                        .map_err(vault_err)?;
                Ok(json!({"code": code, "counter": counter}))
            })
        },
    );
    r.register(
        FnDesc::new("account.otp_set", Effect::Mutates)
            .vaults_secrets()
            .idempotent()
            .doc("Updates OTP parameters atomically (counter rollback allowed). Returns {kind, algorithm, digits, period, t0, counter}.")
            .arg("name", "string", "account name")
            .returns("map")
            .example(r#"account.otp_set("alice", #{counter: 0, digits: 6, algorithm: "SHA1"})"#)
            .opts(&[
                ("counter", "int", "HOTP counter (>= 0)"),
                ("period", "int", "TOTP period in seconds (min 1)"),
                ("digits", "int", "1..10 (clamped)"),
                ("algorithm", "string", "SHA1, SHA256 or SHA512 (hyphens allowed)"),
                ("t0", "int", "TOTP epoch in seconds"),
                ("kind", "string", "totp, hotp or steam"),
                ("secret", "string", "RFC 4648 base32 secret"),
                ("label", "string", "seed label"),
            ])
            .enum_values("kind", &["totp", "hotp", "steam"])
            .enum_values("algorithm", &["SHA1", "SHA256", "SHA512", "SHA-1", "SHA-256", "SHA-512"]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("account.otp_set", &v);
                let name = a.req_str("name")?;
                let spec = cx
                    .d
                    .vault
                    .otp_set_checked(&name, a.str("label").as_deref(), |s| {
                        apply_otp_params(&a, s, true)
                    })
                    .map_err(vault_err)??;
                Ok(json!({"kind": spec.kind.as_str(), "algorithm": spec.algorithm.as_str(), "digits": spec.digits, "period": spec.period, "t0": spec.t0, "counter": spec.counter}))
            })
        },
    );
    r.register(
        FnDesc::new("account.recovery_add", Effect::Mutates)
            .vaults_secrets()
            .doc("Stores recovery codes for an account (labels rc1, rc2, …). Returns {added}.")
            .arg("name", "string", "account name")
            .arg("codes", "array", "recovery code strings")
            .returns("map")
            .example(r#"account.recovery_add("alice", ["REC-0001", "REC-0002"])"#),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("account.recovery_add", &v);
                let name = a.req_str("name")?;
                let n =
                    cx.d.vault
                        .recovery_add(&name, &a.strings("codes"))
                        .map_err(vault_err)?;
                Ok(json!({"added": n}))
            })
        },
    );
    r.register(
        FnDesc::new("account.recovery_next", Effect::Mutates)
            .doc("Returns the next unused recovery code and marks it used. A Secret in scripts; masked from Call unless reveal=true (audited).")
            .arg("name", "string", "account name")
            .returns("any")
            .example(r#"account.recovery_next("alice", #{reveal: true})"#)
            .returns_secrets()
            .opts(&[("reveal", "bool", "show the plaintext code (audited)")]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("account.recovery_next", &v);
                let name = a.req_str("name")?;
                let reveal = wants_reveal(&cx, &a)?;
                let (label, code) = cx
                    .d
                    .vault
                    .recovery_next_with_label(&name)
                    .map_err(vault_err)?;
                let reference = format!("secret:{name}/{label}");
                if reveal && !cx.exec {
                    audit_reveal(&cx, &format!("kage://acct/{name}/recovery"));
                }
                Ok(secret_value(
                    &cx,
                    "recovery_code",
                    &reference,
                    code.as_bytes(),
                    reveal,
                ))
            })
        },
    );

    r.register(
        FnDesc::new("secret.set", Effect::Mutates)
            .vaults_secrets()
            .idempotent()
            .doc("Stores or replaces a secret, vault-wide or on an account. Tool keys include 2captcha.api_key, fumi.token and oast.token; returns {label, kind, value} (masked).")
            .arg("label", "string", "secret label")
            .arg("value", "string", "secret value")
            .returns("map")
            .example(r#"secret.set("api_token", "REPLACE_ME", #{account: "alice", kind: "api_key"})"#)
            .opts(&[
                ("account", "string", "account name (omit for vault-wide)"),
                ("kind", "string", "common: password, token, cookie, api_key, recovery_code, private_key, tool, other (default: tool if label contains '.', else token)"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("secret.set", &v);
                let label = a.req_str("label")?;
                let value = a.req_str("value")?;
                let kind = a.str("kind").unwrap_or_else(|| if label.contains('.') { "tool".to_owned() } else { "token".to_owned() });
                let info = cx.d.vault.secret_set(a.str("account").as_deref(), &kind, &label, value.as_bytes(), &json!({})).map_err(vault_err)?;
                Ok(json!({"label": info.label, "kind": info.kind, "value": info.masked}))
            })
        },
    );
    r.register(
        FnDesc::new("secret.get", Effect::Reads)
            .doc("Reads a secret: a Secret in scripts, masked from Call unless reveal=true (audited).")
            .arg("label", "string", "secret label")
            .returns("any")
            .example(r#"secret.get("api_token", #{account: "alice", kind: "api_key"})"#)
            .returns_secrets()
            .opts(&[("account", "string", "account name"), ("kind", "string", "secret kind (disambiguates duplicate labels)"), ("reveal", "bool", "show plaintext (audited)")])
            .escalates("reveal", Effect::Mutates),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("secret.get", &v);
                let label = a.req_str("label")?;
                let account = a.str("account");
                let kind = a.str("kind");
                let reveal = wants_reveal(&cx, &a)?;
                let (info, value) = cx
                    .d
                    .vault
                    .secret_get(account.as_deref(), kind.as_deref(), &label)
                    .map_err(vault_err)?;
                let reference = match &account {
                    Some(acc) => format!("secret:{acc}/{label}"),
                    None => format!("secret:{label}"),
                };
                if reveal && !cx.exec {
                    cx.d.vault.mark_revealed(info.id).map_err(vault_err)?;
                    audit_reveal(&cx, &reference);
                }
                Ok(secret_value(&cx, &info.kind, &reference, &value, reveal))
            })
        },
    );
    r.register(
        FnDesc::new("secret.ls", Effect::Reads)
            .doc("Lists secrets (masked), vault-wide or for one account. Returns {items: [{label, kind, value, updated}]}.")
            .returns("map")
            .example(r#"secret.ls(#{account: "alice"}).items"#)
            .opts(&[("account", "string", "account name (omit for vault-wide)")]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("secret.ls", &v);
                let list = cx.d.vault.secret_ls(a.str("account").as_deref()).map_err(vault_err)?;
                Ok(json!({"items": list.iter().map(|s| json!({"label": s.label, "kind": s.kind, "value": s.masked, "updated": s.updated})).collect::<Vec<_>>()}))
            })
        },
    );
    r.register(
        FnDesc::new("secret.rm", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Deletes a secret. Returns {removed}.")
            .arg("label", "string", "secret label")
            .returns("map")
            .example(r#"secret.rm("api_token", #{account: "alice"})"#)
            .opts(&[
                ("account", "string", "account name (omit for vault-wide)"),
                (
                    "kind",
                    "string",
                    "secret kind (disambiguates duplicate labels)",
                ),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("secret.rm", &v);
                let label = a.req_str("label")?;
                cx.d.vault
                    .secret_rm_kind(
                        a.str("account").as_deref(),
                        a.str("kind").as_deref(),
                        &label,
                    )
                    .map_err(vault_err)?;
                Ok(json!({"removed": label}))
            })
        },
    );

    r.register(
        FnDesc::new("secret.forget_derived", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Forgets script-derived secret values kept for output masking (audited). Recorded traffic holding them becomes readable again; refused under vault.reveal=never. Returns {forgotten}.")
            .returns("map")
            .example(r#"secret.forget_derived().forgotten"#),
        |cx: Cx, _v| {
            blocking(cx, move |cx| {
                let n = cx.d.vault.derived_clear().map_err(vault_err)?;
                audit_reveal(&cx, "secret.forget_derived");
                Ok(json!({"forgotten": n}))
            })
        },
    );

    r.register(
        FnDesc::new("vault.reveal", Effect::Mutates)
            .doc("Reveals the plaintext of a vault reference (audited). Returns {value}; backs Secret.reveal().")
            .arg("ref", "string", "acct:NAME.FIELD, secret:LABEL or secret:ACCOUNT/LABEL")
            .opts(&[("kind", "string", "secret kind (disambiguates duplicate labels)")])
            .returns("map")
            .example(r#"vault.reveal("acct:alice.password").value"#),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("vault.reveal", &v);
                let r = a.req_str("ref")?;
                let secret_kind = a.str("kind");
                let (kind, arg) = r.split_once(':').ok_or_else(|| {
                    CallError::usage("ref: acct:NAME.FIELD or secret:LABEL")
                        .with_hint("e.g. acct:alice.password, secret:api_token, or secret:alice/api_token")
                })?;
                let resolved = cx
                    .d
                    .vault
                    .resolve_vault_kind(kind, arg, secret_kind.as_deref())
                    .ok_or_else(|| {
                        CallError::usage("ref: acct:… or secret:…")
                            .with_hint("e.g. acct:alice.password, secret:api_token, or secret:alice/api_token")
                    })?
                    .map_err(vault_err)?;
                audit_reveal(&cx, &r);
                Ok(json!({"value": resolved.value}))
            })
        },
    );
    r.register(
        FnDesc::new("vault.status", Effect::Reads)
            .doc("Reports vault path, sealing state, key status and item counts.")
            .returns("map")
            .example(r#"vault.status()"#),
        |cx: Cx, _v| {
            blocking(cx, move |cx| {
                Ok(
                    serde_json::to_value(cx.d.vault.status().map_err(vault_err)?)
                        .unwrap_or_default(),
                )
            })
        },
    );
    r.register(
        FnDesc::new("vault.audit", Effect::Reads)
            .doc("Lists vault reveals, exports and forges, newest first. Returns {items}.")
            .returns("map")
            .example(r#"vault.audit(#{limit: 20}).items"#)
            .opts(&[("limit", "int", "max rows, 1..10000 (default 50)")]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("vault.audit", &v);
                let rows =
                    cx.d.vault
                        .audit_ls(
                            usize::try_from(a.i64_or("limit", 50)?.clamp(1, 10_000)).unwrap_or(50),
                        )
                        .map_err(vault_err)?;
                Ok(json!({"items": rows}))
            })
        },
    );
    r.register(
        FnDesc::new("vault.seal", Effect::Mutates)
            .idempotent()
            .doc("Enables AES-256-GCM sealing of secrets, OTP seeds and passkey keys. Uses KAGE_VAULT_KEY or creates _vault/vault.key (0600); returns {sealed, key_file}.")
            .returns("map")
            .example(r#"vault.seal().key_file"#),
        |cx: Cx, _v| {
            blocking(cx, move |cx| {
                let key = cx.d.vault.seal().map_err(vault_err)?;
                let _ = cx.d.vault.audit(&cx.s.id, "seal", "vault", false);
                Ok(json!({"sealed": true, "key_file": key}))
            })
        },
    );
    r.register(
        FnDesc::new("vault.unseal", Effect::Mutates)
            .idempotent()
            .doc("Disables vault sealing and stores values in plaintext again. Returns {sealed}.")
            .returns("map")
            .example(r#"vault.unseal()"#),
        |cx: Cx, _v| {
            blocking(cx, move |cx| {
                cx.d.vault.unseal().map_err(vault_err)?;
                let _ = cx.d.vault.audit(&cx.s.id, "unseal", "vault", false);
                // PKCS#11 PINs in the vault may be readable now.
                let _ = super::net::apply(&cx.d);
                Ok(json!({"sealed": false}))
            })
        },
    );
    r.register(
        FnDesc::new("vault.import", Effect::Mutates)
            .vaults_secrets()
            .doc("Imports accounts and mailboxes from a SATO CSV export (existing names skipped). Files must be UTF-8 inside the project (<= 64 MiB each); `enc:v1:` values decrypt with `key` or SATO_SECRET_KEY. Returns {accounts, skipped, mailboxes}.")
            .arg("from", "string", "export format (sato)")
            .returns("map")
            .example(r#"vault.import("sato", #{accounts: "test_accounts.csv", mailboxes: "mailboxes.csv"})"#)
            .opts(&[
                ("accounts", "path", "test_accounts.csv (required)"),
                ("task_accounts", "path", "task_accounts.csv"),
                ("mailboxes", "path", "mailboxes.csv"),
                ("key", "file_or_text", "secret.key (<= 4 KiB) or 32-byte hex/base64 key (default SATO_SECRET_KEY)"),
                ("task", "int", "only accounts of this SATO task"),
            ])
            .enum_values("from", &["sato"]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("vault.import", &v);
                if a.req_str("from")? != "sato" {
                    return Err(CallError::usage("vault import supports: sato")
                        .with_hint("pass from: \"sato\" with accounts: \"test_accounts.csv\""));
                }
                let read = |k: &str| -> Result<Option<String>, CallError> {
                    a.str(k)
                        .map(|p| {
                            crate::confine::read_confined(&cx.d, &p, MAX_SATO_CSV, k).and_then(
                                |(_, b)| {
                                    String::from_utf8(b).map_err(|_| {
                                        CallError::usage(format!("{k} {p}: not UTF-8"))
                                            .with_hint("export the CSV as UTF-8")
                                    })
                                },
                            )
                        })
                        .transpose()
                };
                let accounts = read("accounts")?.ok_or_else(|| {
                    CallError::usage("missing --accounts test_accounts.csv")
                        .with_hint("pass accounts: \"test_accounts.csv\" (a file inside the project)")
                })?;
                let key_src = a.str("key").or_else(|| std::env::var("SATO_SECRET_KEY").ok());
                let key = match key_src {
                    None => None,
                    Some(k) => {
                        let text = match crate::confine::read_file_or_text(&cx.d, &k, MAX_KEY_FILE, "key")? {
                            Some(b) => String::from_utf8_lossy(&b).into_owned(),
                            None => k,
                        };
                        Some(kage_vault::seal::SealKey::parse(&text).map_err(|_| {
                            CallError::usage("the SATO key must be 32 bytes, hex or base64")
                                .with_hint("pass a secret.key path, 64 hex chars or base64 (or set SATO_SECRET_KEY)")
                        })?)
                    }
                };
                let (ta, mb) = (read("task_accounts")?, read("mailboxes")?);
                let rep = cx
                    .d
                    .vault
                    .import_sato(
                        &kage_vault::import::SatoExport { accounts_csv: &accounts, task_accounts_csv: ta.as_deref(), mailboxes_csv: mb.as_deref(), task: a.i64("task")? },
                        key.as_ref(),
                    )
                    .map_err(vault_err)?;
                let boxes = super::mail::register_imported(&cx.d, &cx.s.id, &rep.mailboxes)?;
                let _ = cx.d.vault.audit(&cx.s.id, "import", "sato", false);
                Ok(json!({"accounts": rep.accounts, "skipped": rep.skipped, "mailboxes": boxes}))
            })
        },
    );
    r.register(
        FnDesc::new("otp.code", Effect::Reads)
            .doc("Computes an OTP code from a raw base32 secret or Secret. Defaults to TOTP, or HOTP when `counter` is set; returns {code}.")
            .arg("secret", "string", "RFC 4648 base32 secret")
            .returns("map")
            .example(r#"otp.code("AAAQEAYEAUDAOCAJ", #{digits: 6, period: 30}).code"#)
            .opts(&[
                ("kind", "string", "totp, hotp or steam"),
                ("algorithm", "string", "SHA1 (default), SHA256 or SHA512 (hyphens allowed)"),
                ("digits", "int", "1..10 (default 6, clamped)"),
                ("period", "int", "TOTP period in seconds (default 30, min 1)"),
                ("t0", "int", "TOTP epoch in seconds (default 0)"),
                ("counter", "int", "HOTP counter (>= 0)"),
                ("at", "int", "unix timestamp in seconds (default now)"),
            ])
            .enum_values("kind", &["totp", "hotp", "steam"])
            .enum_values("algorithm", &["SHA1", "SHA256", "SHA512", "SHA-1", "SHA-256", "SHA-512"]),
        |_cx: Cx, v| async move {
            let a = Args::new("otp.code", &v);
            let key = otp::base32_decode(&a.req_str("secret")?)
                .filter(|k| !k.is_empty())
                .ok_or_else(|| {
                    CallError::usage("secret is not base32")
                        .with_hint("use RFC 4648 base32 (A-Z, 2-7)")
                })?;
            let mut spec = OtpSpec { secret: key, ..OtpSpec::default() };
            apply_otp_params(&a, &mut spec, false)?;
            if a.i64("counter")?.is_some() && a.str("kind").is_none() {
                spec.kind = OtpKind::Hotp;
            }
            let at = a.i64_or("at", now())?;
            let code = match spec.kind {
                OtpKind::Totp => otp::totp(spec.algorithm, &spec.secret, at, spec.period, spec.t0, spec.digits),
                OtpKind::Hotp => otp::hotp(spec.algorithm, &spec.secret, spec.counter, spec.digits),
                OtpKind::Steam => otp::steam(&spec.secret, at),
            };
            Ok(json!({"code": code}))
        },
    );

    // ---- passkeys ----
    r.register(
        FnDesc::new("passkey.new", Effect::Mutates)
            .doc("Creates a software passkey for an account and RP. Returns passkey metadata with `handle`.")
            .arg("account", "string", "account name")
            .returns("map")
            .example(r#"passkey.new("alice", #{rp: "t.com", alg: "es256"}).handle"#)
            .opts(&[
                ("rp", "string", "RP id/domain (required)"),
                ("alg", "string", "es256 (default), eddsa or rs256 (also ed25519 or COSE -7, -8, -257)"),
                ("discoverable", "bool", "resident key (default true)"),
                ("be", "bool", "backup eligible (default false)"),
                ("bs", "bool", "backup state (default false)"),
                ("aaguid", "string", "16 bytes hex or base64url"),
                ("cred_id", "string", "credential id (hex: or base64url)"),
                ("user_handle", "string", "user handle (hex: or base64url)"),
                ("user_name", "string", "user name (default account)"),
                ("counter", "string", "initial counter >= 0, or none (default 0)"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("passkey.new", &v);
                let account = a.req_str("account")?;
                let rp = a.req_str("rp")?;
                let sign_count = match a.str("counter").as_deref() {
                    None => Some(0),
                    Some("none") => None,
                    Some(n) => Some(n.parse().map_err(|_| {
                        CallError::usage("counter: N or none")
                            .with_hint("pass a non-negative integer string like \"0\" or \"none\"")
                    })?),
                };
                let p = cx
                    .d
                    .vault
                    .passkey_new(&NewPasskey {
                        account: account.clone(),
                        rp_id: rp.clone(),
                        alg: Alg::parse(&a.str_or("alg", "es256")).ok_or_else(|| {
                            CallError::usage("alg: es256, eddsa or rs256")
                                .with_hint("use es256, eddsa or rs256 (or COSE -7, -8, -257)")
                        })?,
                        discoverable: a.get("discoverable").is_none() || a.bool("discoverable")?,
                        be: a.bool("be")?,
                        bs: a.bool("bs")?,
                        aaguid: bytes_arg(&a, "aaguid")?.unwrap_or_default(),
                        credential_id: bytes_arg(&a, "cred_id")?.unwrap_or_default(),
                        user_handle: bytes_arg(&a, "user_handle")?.unwrap_or_default(),
                        user_name: a.str("user_name").unwrap_or(account.clone()),
                        sign_count,
                        private_key_pkcs8: None,
                        origin: "vault".to_owned(),
                    })
                    .map_err(vault_err)?;
                cx.d.events.emit("passkey", &cx.s.id, &format!("kage://acct/{account}/passkey/{} created rp={rp}", p.id), json!({"account": account, "id": p.id, "rp": rp}));
                Ok(passkey_summary(&p))
            })
        },
    );
    r.register(
        FnDesc::new("passkey.ls", Effect::Reads)
            .doc("Lists passkey metadata, optionally filtered by account or RP. Returns {items}.")
            .returns("map")
            .example(r#"passkey.ls(#{account: "alice", rp: "t.com"}).items"#)
            .opts(&[
                ("account", "string", "account name"),
                ("rp", "string", "RP id/domain"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("passkey.ls", &v);
                let list =
                    cx.d.vault
                        .passkey_ls_meta(a.str("account").as_deref(), a.str("rp").as_deref())
                        .map_err(vault_err)?;
                Ok(json!({"items": list.iter().map(passkey_summary).collect::<Vec<_>>()}))
            })
        },
    );
    r.register(
        FnDesc::new("passkey.register", Effect::Mutates)
            .doc("Builds a WebAuthn registration response (navigator.credentials.create JSON) for a passkey. Requires `origin` and `challenge` from the RP.")
            .arg("passkey", "string", "passkey id, handle, or account (+ rp)")
            .returns("map")
            .example(r#"passkey.register("alice", #{rp: "t.com", origin: "https://t.com", challenge: "<base64url>"})"#)
            .opts(&[
                ("rp", "string", "RP id when selecting by account"),
                ("origin", "string", "https://… origin (required)"),
                ("challenge", "string", "base64url challenge (required)"),
                ("attestation", "string", "none (default), packed or packed-self"),
                ("flags", "string", "UP,UV,BE,BS,AT,ED or 0xNN"),
                ("rp_id_hash", "string", "32 bytes hex/base64url"),
                ("client_data", "string", "raw clientDataJSON override"),
                ("type", "string", "clientDataJSON type (default webauthn.create)"),
                ("cross_origin", "bool", "clientDataJSON crossOrigin (default false)"),
                ("top_origin", "string", "clientDataJSON topOrigin"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("passkey.register", &v);
                let p = find_passkey(&cx.d.vault, &a, "passkey")?;
                passkey::register(&p, &ceremony(&a)?).map_err(vault_err)
            })
        },
    );
    r.register(
        FnDesc::new("passkey.sign", Effect::Mutates)
            .doc("Builds a WebAuthn assertion (navigator.credentials.get JSON) and updates the stored counter. Requires `origin` and `challenge`; adds `vault` summary.")
            .arg("passkey", "string", "passkey id, handle, or account (+ rp)")
            .returns("map")
            .example(r#"passkey.sign("alice", #{rp: "t.com", origin: "https://t.com", challenge: "<base64url>", counter: "+1"})"#)
            .opts(&[
                ("rp", "string", "RP id when selecting by account"),
                ("origin", "string", "https://… origin (required)"),
                ("challenge", "string", "base64url challenge (required)"),
                ("counter", "string", "+1 (default), keep or N (rollback/jump; stored)"),
                ("flags", "string", "UP,UV,BE,BS,AT,ED or 0xNN"),
                ("rp_id_hash", "string", "32 bytes hex/base64url"),
                ("client_data", "string", "raw clientDataJSON override"),
                ("type", "string", "clientDataJSON type (default webauthn.get)"),
                ("cross_origin", "bool", "clientDataJSON crossOrigin (default false)"),
                ("top_origin", "string", "clientDataJSON topOrigin"),
                ("user_handle", "string", "returned userHandle override (hex/base64url)"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("passkey.sign", &v);
                let p = find_passkey(&cx.d.vault, &a, "passkey")?;
                let (resp, updated) = cx.d.vault.passkey_sign(&p, &ceremony(&a)?).map_err(vault_err)?;
                let _ = cx.d.vault.audit(&cx.s.id, "passkey-sign", &format!("kage://acct/{}/passkey/{}", p.account, p.id), false);
                let mut out = resp;
                out["vault"] = passkey_summary(&updated);
                Ok(out)
            })
        },
    );
    r.register(
        FnDesc::new("passkey.set", Effect::Mutates)
            .idempotent()
            .doc("Updates stored passkey state (counter, flags, key or identifiers). Returns updated passkey metadata.")
            .arg("passkey", "string", "passkey id or handle")
            .returns("map")
            .example(r#"passkey.set("kage://acct/alice/passkey/1", #{sign_count: "5", be: true})"#)
            .opts(&[
                ("sign_count", "string", "counter >= 0 or none"),
                ("be", "bool", "backup eligible"),
                ("bs", "bool", "backup state"),
                ("key", "string", "PKCS#8 private key (hex: or base64url)"),
                ("alg", "string", "key algorithm: es256, eddsa or rs256"),
                ("user_handle", "string", "user handle (hex: or base64url)"),
                ("cred_id", "string", "credential id (hex: or base64url)"),
                ("aaguid", "string", "16 bytes hex or base64url"),
                ("rp", "string", "RP id/domain"),
                ("user_name", "string", "user name"),
                ("discoverable", "bool", "resident key"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("passkey.set", &v);
                let mut p = find_passkey(&cx.d.vault, &a, "passkey")?;
                match a.str("sign_count").as_deref() {
                    None => {}
                    Some("none") => p.sign_count = None,
                    Some(n) => {
                        p.sign_count = Some(n.parse().map_err(|_| {
                            CallError::usage("sign_count: N or none")
                                .with_hint("pass a non-negative integer string or \"none\"")
                        })?)
                    }
                }
                if a.get("be").is_some() {
                    p.be = a.bool("be")?;
                }
                if a.get("bs").is_some() {
                    p.bs = a.bool("bs")?;
                }
                if a.get("discoverable").is_some() {
                    p.discoverable = a.bool("discoverable")?;
                }
                if let Some(k) = bytes_arg(&a, "key")? {
                    let alg = match a.str("alg") {
                        Some(s) => Alg::parse(&s).ok_or_else(|| {
                            CallError::usage("alg: es256, eddsa or rs256")
                                .with_hint("use es256, eddsa or rs256 (or COSE -7, -8, -257)")
                        })?,
                        None => Alg::from_cose(p.alg).unwrap_or(Alg::Es256),
                    };
                    p.public_key_cose = passkey::cose_public_key(alg, &k).map_err(vault_err)?;
                    p.private_key_pkcs8 = k;
                    p.alg = alg.cose();
                }
                if let Some(b) = bytes_arg(&a, "user_handle")? {
                    p.user_handle = b;
                }
                if let Some(b) = bytes_arg(&a, "cred_id")? {
                    p.credential_id = b;
                }
                if let Some(b) = bytes_arg(&a, "aaguid")? {
                    p.aaguid = b;
                }
                if let Some(rp) = a.str("rp") {
                    p.rp_id = rp;
                }
                if let Some(u) = a.text("user_name") {
                    p.user_name = u;
                }
                let p = cx.d.vault.passkey_update(&p).map_err(vault_err)?;
                let _ = cx.d.vault.audit(&cx.s.id, "passkey-set", &format!("kage://acct/{}/passkey/{}", p.account, p.id), false);
                Ok(passkey_summary(&p))
            })
        },
    );
    r.register(
        FnDesc::new("passkey.export", Effect::Mutates)
            .doc("Exports a passkey as pkcs8 (default, private), jwk (public + kage_pkcs8) or cose (public). Audited.")
            .arg("passkey", "string", "passkey id or handle")
            .returns("map")
            .example(r#"passkey.export("kage://acct/alice/passkey/1", #{format: "jwk"})"#)
            .opts(&[("format", "string", "pkcs8 (default), jwk or cose")])
            .enum_values("format", &["pkcs8", "jwk", "cose"]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("passkey.export", &v);
                let p = find_passkey(&cx.d.vault, &a, "passkey")?;
                let fmt = a.str_or("format", "pkcs8");
                let out = passkey::export(&p, &fmt).map_err(vault_err)?;
                let _ = cx.d.vault.audit(&cx.s.id, "passkey-export", &format!("kage://acct/{}/passkey/{} {fmt}", p.account, p.id), fmt != "cose");
                Ok(out)
            })
        },
    );
    r.register(
        FnDesc::new("passkey.import", Effect::Mutates)
            .vaults_secrets()
            .doc("Imports a passkey from a PKCS#8 private key. Requires `rp` and `pkcs8`; returns passkey metadata.")
            .arg("account", "string", "account name")
            .returns("map")
            .example(r#"passkey.import("alice", #{rp: "t.com", pkcs8: "<base64url>", cred_id: "<base64url>"})"#)
            .opts(&[
                ("rp", "string", "RP id/domain (required)"),
                ("pkcs8", "string", "PKCS#8 private key, hex: or base64url (required)"),
                ("alg", "string", "es256 (default), eddsa or rs256 (also ed25519 or COSE -7, -8, -257)"),
                ("cred_id", "string", "credential id (hex: or base64url)"),
                ("user_handle", "string", "user handle (hex: or base64url)"),
                ("counter", "string", "initial counter >= 0 or none (default 0)"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("passkey.import", &v);
                let account = a.req_str("account")?;
                let key = bytes_arg(&a, "pkcs8")?.ok_or_else(|| {
                    CallError::usage("missing argument `pkcs8`")
                        .with_hint("pass pkcs8 as hex (hex:...) or base64url")
                })?;
                let sign_count = match a.str("counter").as_deref() {
                    None => Some(0),
                    Some("none") => None,
                    Some(n) => Some(n.parse().map_err(|_| {
                        CallError::usage("counter: N or none")
                            .with_hint("pass a non-negative integer string like \"0\" or \"none\"")
                    })?),
                };
                let p = cx
                    .d
                    .vault
                    .passkey_new(&NewPasskey {
                        account,
                        rp_id: a.req_str("rp")?,
                        alg: Alg::parse(&a.str_or("alg", "es256")).ok_or_else(|| {
                            CallError::usage("alg: es256, eddsa or rs256")
                                .with_hint("use es256, eddsa or rs256 (or COSE -7, -8, -257)")
                        })?,
                        credential_id: bytes_arg(&a, "cred_id")?.unwrap_or_default(),
                        user_handle: bytes_arg(&a, "user_handle")?.unwrap_or_default(),
                        sign_count,
                        private_key_pkcs8: Some(key),
                        origin: "import".to_owned(),
                        ..NewPasskey::default()
                    })
                    .map_err(vault_err)?;
                Ok(passkey_summary(&p))
            })
        },
    );
    r.register(
        FnDesc::new("passkey.forge", Effect::Mutates)
            .doc("Signs raw authenticatorData || clientDataHash with a passkey's key (audited). Returns {signature} (base64url).")
            .arg("passkey", "string", "passkey id or handle")
            .returns("map")
            .example(r#"passkey.forge("kage://acct/alice/passkey/1", #{auth_data: "<hex>", client_data_hash: "<hex>"}).signature"#)
            .opts(&[
                ("auth_data", "string", "hex or base64url (required)"),
                ("client_data_hash", "string", "32 bytes hex or base64url (required)"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("passkey.forge", &v);
                let p = find_passkey(&cx.d.vault, &a, "passkey")?;
                let ad = bytes_arg(&a, "auth_data")?.ok_or_else(|| {
                    CallError::usage("missing auth_data")
                        .with_hint("pass auth_data as hex (hex:...) or base64url")
                })?;
                let h = bytes_arg(&a, "client_data_hash")?.ok_or_else(|| {
                    CallError::usage("missing client_data_hash")
                        .with_hint("pass 32-byte client_data_hash as hex (hex:...) or base64url")
                })?;
                let sig = passkey::forge(&p, &ad, &h).map_err(vault_err)?;
                let _ = cx.d.vault.audit(&cx.s.id, "passkey-forge", &format!("kage://acct/{}/passkey/{}", p.account, p.id), false);
                Ok(json!({"signature": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig)}))
            })
        },
    );
    r.register(
        FnDesc::new("passkey.rm", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Deletes a passkey. Returns {removed}.")
            .arg("passkey", "string", "passkey id or handle")
            .returns("map")
            .example(r#"passkey.rm("kage://acct/alice/passkey/1")"#),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("passkey.rm", &v);
                let p = find_passkey(&cx.d.vault, &a, "passkey")?;
                cx.d.vault.passkey_rm(p.id).map_err(vault_err)?;
                Ok(json!({"removed": p.id}))
            })
        },
    );
}

#[cfg(test)]
mod tests {
    use super::super::persona::tests::TestEnv;
    use super::*;

    #[test]
    fn patch_of_clears_with_empty_strings() {
        let v = json!({"name": "a", "notes": "", "email": ""});
        let p = patch_of(&Args::new("account.set", &v));
        assert_eq!(p.notes.as_deref(), Some(""));
        assert_eq!(p.email.as_deref(), Some(""));
        assert_eq!(p.role, None);
    }

    #[test]
    fn a_missing_value_hint_ignores_the_names_in_the_message() {
        for (missing, hint) in [
            (
                "account secret-shop",
                "kage account ls, or create it with kage account new NAME",
            ),
            ("secret my-account/token", "kage secret ls"),
            ("passkey 7", "kage passkey ls"),
            (
                "OTP seed of alice",
                "kage account otp add NAME --secret BASE32",
            ),
        ] {
            let e = vault_err(VaultError::NotFound(missing.to_owned()));
            assert_eq!(e.hint, hint, "{missing}");
        }
    }

    #[test]
    fn sanitize_profile_name_replaces_invalid_and_clamps() {
        assert_eq!(
            sanitize_profile_name("alice@target.com"),
            "alice-target.com"
        );
        assert_eq!(sanitize_profile_name("ok_name-1.2"), "ok_name-1.2");
        let long = "a".repeat(80);
        assert_eq!(sanitize_profile_name(&long).len(), 64);
    }

    #[tokio::test]
    async fn secret_get_rm_and_account_reveal_support_kind() {
        let env = TestEnv::new("vault-kind");
        env.call(
            "secret.set",
            json!({"label": "api", "value": "tok-val", "kind": "token"}),
        )
        .await
        .unwrap();
        env.call(
            "secret.set",
            json!({"label": "api", "value": "key-val", "kind": "api_key"}),
        )
        .await
        .unwrap();
        assert_eq!(
            env.call(
                "secret.get",
                json!({"label": "api", "kind": "token", "reveal": true})
            )
            .await
            .unwrap(),
            json!("tok-val")
        );
        assert_eq!(
            env.call(
                "secret.get",
                json!({"label": "api", "kind": "api_key", "reveal": true})
            )
            .await
            .unwrap(),
            json!("key-val")
        );
        // Deleting one kind leaves the other kind intact.
        env.call("secret.rm", json!({"label": "api", "kind": "token"}))
            .await
            .unwrap();
        assert_eq!(
            env.call(
                "secret.get",
                json!({"label": "api", "kind": "api_key", "reveal": true})
            )
            .await
            .unwrap(),
            json!("key-val")
        );
        assert_eq!(
            env.call("secret.get", json!({"label": "api", "kind": "token"}))
                .await
                .unwrap_err()
                .code,
            "not_found"
        );

        // Account-scoped duplicate labels across kinds resolved via account.reveal(kind).
        env.call("account.new", json!({"name": "alice", "password": "pw1"}))
            .await
            .unwrap();
        env.call(
            "secret.set",
            json!({"account": "alice", "label": "password", "kind": "token", "value": "tok-pw"}),
        )
        .await
        .unwrap();
        let r1 = env
            .call(
                "account.reveal",
                json!({"name": "alice", "field": "password", "kind": "password"}),
            )
            .await
            .unwrap();
        assert_eq!(r1["value"], "pw1");
        let r2 = env
            .call(
                "account.reveal",
                json!({"name": "alice", "field": "password", "kind": "token"}),
            )
            .await
            .unwrap();
        assert_eq!(r2["value"], "tok-pw");
    }

    #[tokio::test]
    async fn sealed_vault_without_key_exposes_metadata_and_maps_reveal_to_exit_9() {
        let env = TestEnv::new("vault-sealed-meta");
        env.call(
            "account.new",
            json!({"name": "alice", "password": "secret"}),
        )
        .await
        .unwrap();
        env.call(
            "account.otp_add",
            json!({"name": "alice", "secret": "JBSWY3DPEHPK3PXP"}),
        )
        .await
        .unwrap();
        env.call(
            "passkey.new",
            json!({"account": "alice", "rp": "example.com"}),
        )
        .await
        .unwrap();
        let key_file = env.d.vault.seal().expect("seal").expect("key file");
        std::fs::remove_file(&key_file).expect("remove vault.key");
        // Reopen sealed vault without key.
        let sealed = Vault::open(&env.dir.join("_vault")).expect("open sealed");
        let acct = sealed.account_get("alice").expect("acct");
        let json_acct = account_json(&sealed, &acct);
        assert_eq!(json_acct["otp"]["kind"], "totp");
        assert_eq!(json_acct["passkeys"].as_array().map(Vec::len), Some(1));
        assert_eq!(
            sealed.passkey_ls_meta(Some("alice"), None).unwrap().len(),
            1
        );
        // vault.reveal on a sealed vault returns vault_sealed (exit 9), not not_found (exit 3).
        let err = vault_err(
            sealed
                .resolve_vault("acct", "alice.password")
                .expect("acct kind")
                .unwrap_err(),
        );
        assert_eq!(err.code, "vault_sealed");
        assert_eq!(err.exit, 9);
    }

    #[tokio::test]
    async fn account_otp_set_rejects_bad_base32_and_enums_and_is_atomic() {
        let env = TestEnv::new("vault-otp-set");
        env.call("account.new", json!({"name": "alice"}))
            .await
            .unwrap();
        env.call(
            "account.otp_add",
            json!({"name": "alice", "secret": "JBSWY3DPEHPK3PXP", "period": 30}),
        )
        .await
        .unwrap();

        // Invalid enum value rejected by FnDesc::enum_values.
        let err = env
            .call(
                "account.otp_set",
                json!({"name": "alice", "algorithm": "MD5"}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, "usage");

        // Invalid base32 secret rejected AND earlier field changes (`period: 60`) rolled back.
        let err = env
            .call(
                "account.otp_set",
                json!({"name": "alice", "period": 60, "secret": "!!!invalid!!!"}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, "usage");
        let spec = env.d.vault.otp_get("alice", None).unwrap();
        assert_eq!(spec.period, 30, "partial mutation must be rolled back");

        // Hyphenated algorithm spellings accepted across OTP entry points.
        let updated = env
            .call(
                "account.otp_set",
                json!({"name": "alice", "algorithm": "SHA-256"}),
            )
            .await
            .unwrap();
        assert_eq!(updated["algorithm"], "SHA256");

        let added = env
            .call(
                "account.otp_add",
                json!({"name": "alice", "label": "alt", "secret": "JBSWY3DPEHPK3PXP", "algorithm": "sha-512"}),
            )
            .await
            .unwrap();
        assert_eq!(added["algorithm"], "SHA512");

        let code = env
            .call(
                "otp.code",
                json!({"secret": "JBSWY3DPEHPK3PXP", "algorithm": "SHA-1", "at": 0}),
            )
            .await
            .unwrap();
        assert!(
            code["code"].as_str().is_some_and(|s| s.len() == 6),
            "expected 6-digit OTP code, got {code}"
        );
    }

    #[tokio::test]
    async fn account_new_keeps_existing_profile_validates_upfront_and_rolls_back() {
        let env = TestEnv::new("vault-account-new");
        // Existing profile is stored on the Account.
        let a1 = env
            .call(
                "account.new",
                json!({"name": "alice", "profile": "existing-prof"}),
            )
            .await
            .unwrap();
        assert_eq!(a1["browser_profile"], "existing-prof");

        // Duplicate account fails upfront.
        let err = env
            .call("account.new", json!({"name": "alice"}))
            .await
            .unwrap_err();
        assert_eq!(err.code, "exists");

        // Negative gen_password fails upfront and leaves no account.
        let err = env
            .call("account.new", json!({"name": "bob", "gen_password": -5}))
            .await
            .unwrap_err();
        assert_eq!(err.code, "usage");
        assert!(env.d.vault.account_get("bob").is_err());

        // Pre-existing profile colliding with sanitized name fails upfront before creating account.
        env.d
            .state
            .conn()
            .execute(
                "INSERT INTO profiles(name,shardx_id,account,tag,headless,template,created) VALUES('carol-t.com','sx1','','profile-carol-t.com',1,'',1)",
                [],
            )
            .unwrap();
        let err = env
            .call(
                "account.new",
                json!({"name": "carol@t.com", "profile": "new"}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, "exists");
        assert!(env.d.vault.account_get("carol@t.com").is_err());

        // mailbox: "new" links mail_boxes.account = name (a fake fumi, so no OAST network).
        let fumi = super::super::mail::tests::FakeFumi::start().await;
        fumi.configure(&env);
        let dave = env
            .call("account.new", json!({"name": "dave", "mailbox": "new"}))
            .await
            .unwrap();
        let bx = dave["mailbox"].as_str().unwrap();
        assert!(!bx.is_empty());
        let box_acct: String = env
            .d
            .state
            .conn()
            .query_row(
                "SELECT account FROM mail_boxes WHERE id=?",
                rusqlite::params![bx],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(box_acct, "dave");

        // When profile="new" fails (deterministically triggered by blocking `_browser` with a file
        // so the test does not depend on whether ShardX is installed on the host), BOTH the newly
        // created mailbox and the account are rolled back.
        let browser_dir = env.d.paths.data.join("_browser");
        let _ = std::fs::remove_dir_all(&browser_dir);
        std::fs::write(&browser_dir, b"block-profile-creation").unwrap();
        let err = env
            .call(
                "account.new",
                json!({"name": "eve@t.com", "mailbox": "new", "profile": "new"}),
            )
            .await
            .unwrap_err();
        assert_ne!(err.exit, 0);
        assert!(env.d.vault.account_get("eve@t.com").is_err());
        let leftover_boxes: i64 = env
            .d
            .state
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM mail_boxes WHERE account='eve@t.com'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(leftover_boxes, 0);
        assert_eq!(
            fumi.state.lock().unwrap().boxes.len(),
            1,
            "eve's fumi mailbox is unregistered again"
        );
    }

    #[tokio::test]
    async fn recovery_next_emits_resolvable_secret_ref_and_otp_code_handles_counter() {
        let env = TestEnv::new("vault-recovery-otp");
        env.call("account.new", json!({"name": "alice"}))
            .await
            .unwrap();
        env.call(
            "account.recovery_add",
            json!({"name": "alice", "codes": ["REC-1111", "REC-2222"]}),
        )
        .await
        .unwrap();
        let sec = env
            .call_exec("account.recovery_next", json!({"name": "alice"}))
            .await
            .unwrap();
        let reference = sec["$secret"]["ref"].as_str().unwrap();
        assert_eq!(reference, "secret:alice/rc1");
        let revealed = env
            .call("vault.reveal", json!({"ref": reference}))
            .await
            .unwrap();
        assert_eq!(revealed["value"], "REC-1111");

        // otp.code defaults to HOTP when counter is provided without kind.
        let hotp = env
            .call(
                "otp.code",
                json!({"secret": "JBSWY3DPEHPK3PXP", "counter": 0}),
            )
            .await
            .unwrap();
        assert_eq!(hotp["code"], "282760");
        // 1-char base32 input is rejected instead of hashing an empty key.
        assert_eq!(
            env.call("otp.code", json!({"secret": "A"}))
                .await
                .unwrap_err()
                .code,
            "usage"
        );
    }

    #[tokio::test]
    async fn secret_get_and_vault_reveal_disambiguate_duplicate_labels_by_kind() {
        let env = TestEnv::new("vault-dup-kind-reveal");
        env.call(
            "secret.set",
            json!({"label": "api", "kind": "token", "value": "tok-old"}),
        )
        .await
        .unwrap();
        env.call(
            "secret.set",
            json!({"label": "api", "kind": "note", "value": "note-new"}),
        )
        .await
        .unwrap();

        let sec = env
            .call_exec("secret.get", json!({"label": "api", "kind": "token"}))
            .await
            .unwrap();
        assert_eq!(sec["$secret"]["ref"], "secret:api");
        assert_eq!(sec["$secret"]["kind"], "token");

        let revealed = env
            .call(
                "vault.reveal",
                json!({
                    "ref": sec["$secret"]["ref"],
                    "kind": sec["$secret"]["kind"],
                }),
            )
            .await
            .unwrap();
        assert_eq!(revealed["value"], "tok-old");
    }
}

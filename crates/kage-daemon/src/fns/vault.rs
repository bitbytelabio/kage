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
        VaultError::NotFound(m) => CallError::not_found(format!("{m} not found")),
        VaultError::Exists(m) => CallError::new("exists", format!("{m} already exists"), 2),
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
        json!({"$secret": {"masked": masked, "value": plain, "ref": reference}})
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
    if let Ok(spec) = v.otp_get(&a.name, None) {
        out["otp"] = json!({"kind": spec.kind.as_str(), "algorithm": spec.algorithm.as_str(), "digits": spec.digits, "period": spec.period, "counter": spec.counter, "issuer": spec.issuer});
    }
    if let Ok(pks) = v.passkey_ls(Some(&a.name), None) {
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
/// Largest FUJIN CSV export.
const MAX_FUJIN_CSV: u64 = 64 << 20;
/// Largest FUJIN `secret.key` file.
const MAX_KEY_FILE: u64 = 4096;

/// OTP spec from `uri`, `qr` (base64 image or a file in the project), or `secret` + parameters.
fn otp_spec(d: &Daemon, a: &Args<'_>) -> Result<OtpSpec, CallError> {
    let mut spec = if let Some(uri) = a.str("uri") {
        otpauth::parse(&uri).map_err(|e| CallError::usage(e.to_string()))?
    } else if let Some(qr) = a.str("qr") {
        let bytes = match crate::confine::read_file_or_text(d, &qr, MAX_QR_IMAGE, "qr")? {
            Some(b) => b,
            None => STANDARD
                .decode(qr.trim())
                .map_err(|_| CallError::usage("qr: a file in the project or base64 image bytes"))?,
        };
        let found = otpauth::qr_decode(&bytes).map_err(|e| CallError::usage(e.to_string()))?;
        let uri = found
            .iter()
            .find(|c| c.starts_with("otpauth://"))
            .ok_or_else(|| {
                CallError::usage(format!(
                    "the QR code is not an otpauth:// URI: {:?}",
                    found.first()
                ))
            })?;
        otpauth::parse(uri).map_err(|e| CallError::usage(e.to_string()))?
    } else {
        let s = a
            .req_str("secret")
            .map_err(|e| e.with_hint("pass uri, qr or secret"))?;
        OtpSpec {
            secret: otp::base32_decode(&s)
                .ok_or_else(|| CallError::usage("secret is not base32"))?,
            ..OtpSpec::default()
        }
    };
    apply_otp_params(a, &mut spec)?;
    Ok(spec)
}

fn apply_otp_params(a: &Args<'_>, s: &mut OtpSpec) -> Result<(), CallError> {
    if let Some(k) = a.str("kind") {
        s.kind = OtpKind::parse(&k).ok_or_else(|| CallError::usage("kind: totp, hotp or steam"))?;
    }
    if let Some(al) = a.str("algorithm") {
        s.algorithm = Algorithm::parse(&al)
            .ok_or_else(|| CallError::usage("algorithm: SHA1, SHA256 or SHA512"))?;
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
    if let Some(sec) = a.str("secret")
        && a.get("uri").is_some()
    {
        s.secret =
            otp::base32_decode(&sec).ok_or_else(|| CallError::usage("secret is not base32"))?;
    }
    Ok(())
}

/// Bytes from hex, base64url or base64.
fn bytes_arg(a: &Args<'_>, k: &str) -> Result<Option<Vec<u8>>, CallError> {
    let Some(s) = a.str(k) else { return Ok(None) };
    let s = s.trim();
    if let Some(h) = s.strip_prefix("hex:") {
        return hex::decode(h)
            .map(Some)
            .map_err(|_| CallError::usage(format!("{k}: bad hex")));
    }
    if s.len() % 2 == 0 && s.bytes().all(|b| b.is_ascii_hexdigit()) && s.len() >= 32 {
        return hex::decode(s)
            .map(Some)
            .map_err(|_| CallError::usage(format!("{k}: bad hex")));
    }
    passkey::decode_b64(s)
        .map(Some)
        .map_err(|_| CallError::usage(format!("{k}: hex (hex:…) or base64url")))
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
        let id: i64 = id
            .parse()
            .map_err(|_| CallError::usage("bad passkey handle"))?;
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
        })
}

fn ceremony(a: &Args<'_>) -> Result<Ceremony, CallError> {
    let challenge = match a.str("challenge") {
        Some(c) => passkey::decode_b64(&c).map_err(|_| CallError::usage("challenge: base64url"))?,
        None => {
            return Err(CallError::usage(
                "missing argument `challenge` (base64url, from the RP's options)",
            ));
        }
    };
    Ok(Ceremony {
        origin: a
            .str("origin")
            .ok_or_else(|| CallError::usage("missing argument `origin` (e.g. https://t.com)"))?,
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
            .doc("Creates a test account: identity fields, role/tenant (for authz.matrix), an optional generated password, and links to a mailbox (`mailbox: \"new\"` creates one) and a browser profile (`profile: \"new\"`). Values are masked in output.")
            .arg("name", "string", "account name (letters, digits, - _ . @)")
            .returns("map")
            .example(r#"account.new("alice", #{target: "t.com", email: "alice@t.com", gen_password: 24, role: "admin", tenant: "a"})"#)
            .opts(&[
                ("target", "string", "origin or domain"),
                ("user", "string", "username"),
                ("email", "string", "email"),
                ("display_name", "string", "display name"),
                ("role", "string", "role (authz matrix)"),
                ("tenant", "string", "tenant (authz matrix)"),
                ("password", "string", "a given password"),
                ("gen_password", "int", "generate a password of this length"),
                ("mailbox", "string", "mailbox id, or \"new\""),
                ("profile", "string", "browser profile name, or \"new\""),
                ("persona", "string", "persona key"),
                ("notes", "string", "notes"),
                ("tags", "array", "tags"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("account.new", &v);
            let name = a.req_str("name")?;
            let mut mailbox = a.str_or("mailbox", "");
            if mailbox == "new" {
                let r = cx.d.registry().call(cx.clone(), "mail.new", json!({"label": name, "account": ""})).await?;
                mailbox = r["box"].as_str().unwrap_or_default().to_owned();
            }
            let cx2 = cx.clone();
            let v2 = v.clone();
            let mut out = blocking(cx2, move |cx| {
                let a = Args::new("account.new", &v2);
                let p = patch_of(&a);
                let acct = Account {
                    name: name.clone(),
                    target: p.target.unwrap_or_default(),
                    username: p.username.unwrap_or_default(),
                    email: p.email.unwrap_or_default(),
                    display_name: p.display_name.unwrap_or_default(),
                    role: p.role.unwrap_or_default(),
                    tenant: p.tenant.unwrap_or_default(),
                    mailbox: mailbox.clone(),
                    persona: p.persona.unwrap_or_default(),
                    notes: p.notes.unwrap_or_default(),
                    tags: p.tags.unwrap_or_default(),
                    source: "agent".to_owned(),
                    ..Account::default()
                };
                let mut acct = cx.d.vault.account_new(&acct).map_err(vault_err)?;
                if !mailbox.is_empty() && acct.email.is_empty()
                    && let Ok(addr) = cx.d.state.conn().query_row("SELECT address FROM mail_boxes WHERE id=?", rusqlite::params![mailbox], |r| r.get::<_, String>(0))
                {
                    acct = cx.d.vault.account_set(&name, &AccountPatch { email: Some(addr), ..AccountPatch::default() }).map_err(vault_err)?;
                }
                let pw = match (a.str("password"), a.i64("gen_password")?) {
                    (Some(p), _) => Some(p),
                    (None, Some(n)) => Some(gen_password(usize::try_from(n).unwrap_or(24)).map_err(vault_err)?),
                    _ => None,
                };
                if let Some(pw) = pw {
                    cx.d.vault.secret_set(Some(&name), "password", "password", pw.as_bytes(), &json!({})).map_err(vault_err)?;
                }
                let _ = &mut acct;
                Ok(account_json(&cx.d.vault, &acct))
            })
            .await?;
            if a.str("profile").as_deref() == Some("new") {
                let name = out["name"].as_str().unwrap_or_default().to_owned();
                let r = cx.d.registry().call(cx.clone(), "browser.new", json!({"name": name, "account": name})).await?;
                let pname = r["name"].as_str().unwrap_or_default().to_owned();
                let cx2 = cx.clone();
                out = blocking(cx2, move |cx| {
                    let acct = cx.d.vault.account_set(&name, &AccountPatch { browser_profile: Some(pname), ..AccountPatch::default() }).map_err(vault_err)?;
                    Ok(account_json(&cx.d.vault, &acct))
                })
                .await?;
            }
            Ok(out)
        },
    );
    r.register(
        FnDesc::new("account.ls", Effect::Reads)
            .doc("Accounts (masked), optionally by tenant, role or target.")
            .returns("map")
            .opts(&[("tenant", "string", "tenant"), ("role", "string", "role"), ("target", "string", "target substring")]),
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
            .doc("One account with its masked secrets, OTP parameters and passkeys. In scripts `.password` is a Secret (sent in plaintext, printed masked).")
            .arg("name", "string", "account name or kage://acct/ handle")
            .returns("map"),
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
            .doc("Changes account fields; `password` replaces the stored password.")
            .arg("name", "string", "account name")
            .returns("map")
            .opts(&[
                ("target", "string", ""),
                ("user", "string", ""),
                ("email", "string", ""),
                ("display_name", "string", ""),
                ("role", "string", ""),
                ("tenant", "string", ""),
                ("status", "string", ""),
                ("mailbox", "string", ""),
                ("profile", "string", ""),
                ("persona", "string", ""),
                ("notes", "string", ""),
                ("tags", "array", ""),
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
            .doc("Deletes an account with its secrets, OTP seeds and passkeys.")
            .arg("name", "string", "account name")
            .returns("map"),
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
            .doc("The plaintext of an account field (password, recovery codes, a secret label). Audited (vault_audit + vault-reveal event).")
            .arg("name", "string", "account name")
            .arg("field", "string", "password, or a secret label")
            .returns("map"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("account.reveal", &v);
                let name = a.req_str("name")?;
                let field = a.str_or("field", "password");
                let (info, value) = cx.d.vault.secret_get(Some(&name), None, &field).map_err(vault_err)?;
                cx.d.vault.mark_revealed(info.id).map_err(vault_err)?;
                audit_reveal(&cx, &format!("kage://acct/{name}/secret/{field}"));
                Ok(json!({"account": name, "field": field, "kind": info.kind, "value": String::from_utf8_lossy(&value)}))
            })
        },
    );
    r.register(
        FnDesc::new("account.otp_add", Effect::Mutates)
            .vaults_secrets()
            .doc("Enrols an OTP seed from an otpauth:// URI, a QR image (file path or base64) or a base32 secret; parameters override (kind totp|hotp|steam, algorithm, digits, period, t0, counter).")
            .arg("name", "string", "account name")
            .returns("map")
            .opts(&[
                ("uri", "string", "otpauth:// URI"),
                ("qr", "file_or_text", "QR image: file path or base64 bytes"),
                ("secret", "string", "base32 secret"),
                ("kind", "string", "totp, hotp or steam"),
                ("algorithm", "string", "SHA1, SHA256, SHA512"),
                ("digits", "int", "1..10"),
                ("period", "int", "seconds"),
                ("t0", "int", "TOTP epoch"),
                ("counter", "int", "HOTP counter"),
                ("label", "string", "seed label (default `default`)"),
            ]),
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
            .doc("The account's current OTP code (TOTP/Steam at `at` shifted by `window` periods; HOTP shows the stored counter's code without advancing — use account.hotp).")
            .arg("name", "string", "account name")
            .returns("map")
            .opts(&[("at", "int", "unix time (default now)"), ("window", "int", "periods to shift (-1, 1…)"), ("label", "string", "seed label")]),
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
            .doc("The HOTP code of the stored counter; the counter then advances.")
            .arg("name", "string", "account name")
            .returns("map")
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
            .doc("Edits OTP parameters directly: counter (rollback included), period, digits, algorithm, t0, kind, secret.")
            .arg("name", "string", "account name")
            .returns("map")
            .opts(&[("counter", "int", ""), ("period", "int", ""), ("digits", "int", ""), ("algorithm", "string", ""), ("t0", "int", ""), ("kind", "string", ""), ("secret", "string", "base32"), ("label", "string", "")]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("account.otp_set", &v);
                let name = a.req_str("name")?;
                let mut err = None;
                let spec = cx
                    .d
                    .vault
                    .otp_set(&name, a.str("label").as_deref(), |s| {
                        if let Err(e) = apply_otp_params(&a, s) {
                            err = Some(e);
                        }
                        if let Some(sec) = a.str("secret")
                            && let Some(k) = otp::base32_decode(&sec)
                        {
                            s.secret = k;
                        }
                    })
                    .map_err(vault_err)?;
                if let Some(e) = err {
                    return Err(e);
                }
                Ok(json!({"kind": spec.kind.as_str(), "algorithm": spec.algorithm.as_str(), "digits": spec.digits, "period": spec.period, "t0": spec.t0, "counter": spec.counter}))
            })
        },
    );
    r.register(
        FnDesc::new("account.recovery_add", Effect::Mutates)
            .vaults_secrets()
            .doc("Stores recovery codes of an account.")
            .arg("name", "string", "account name")
            .arg("codes", "array", "codes")
            .returns("map"),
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
            .doc("The next unused recovery code (marked used). A Secret in scripts; masked from Call unless reveal.")
            .arg("name", "string", "account name")
            .returns("any")
            .opts(&[("reveal", "bool", "show the code (audited)")]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("account.recovery_next", &v);
                let name = a.req_str("name")?;
                let reveal = wants_reveal(&cx, &a)?;
                let code = cx.d.vault.recovery_next(&name).map_err(vault_err)?;
                if reveal && !cx.exec {
                    audit_reveal(&cx, &format!("kage://acct/{name}/recovery"));
                }
                Ok(secret_value(&cx, "recovery_code", "", code.as_bytes(), reveal))
            })
        },
    );

    r.register(
        FnDesc::new("secret.set", Effect::Mutates)
            .vaults_secrets()
            .idempotent()
            .doc("Stores a secret (token, cookie, api_key, tool key such as 2captcha.api_key / fumi.token / oast.token, …), vault-wide or on an account.")
            .arg("label", "string", "label")
            .arg("value", "string", "value")
            .returns("map")
            .opts(&[("account", "string", "account name"), ("kind", "string", "password, token, cookie, api_key, recovery_code, private_key, tool, other")]),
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
            .doc("A secret: a Secret in scripts (usable without revealing), masked from Call unless `reveal` (audited).")
            .arg("label", "string", "label")
            .returns("any")
            .opts(&[("account", "string", "account name"), ("reveal", "bool", "show the value (audited)")])
            .escalates("reveal", Effect::Mutates),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("secret.get", &v);
                let label = a.req_str("label")?;
                let account = a.str("account");
                let reveal = wants_reveal(&cx, &a)?;
                let (info, value) = cx.d.vault.secret_get(account.as_deref(), None, &label).map_err(vault_err)?;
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
            .doc("Secrets (masked), vault-wide or of an account.")
            .returns("map")
            .opts(&[("account", "string", "account name")]),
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
            .doc("Deletes a secret.")
            .arg("label", "string", "label")
            .returns("map")
            .opts(&[("account", "string", "account name")]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("secret.rm", &v);
                let label = a.req_str("label")?;
                cx.d.vault
                    .secret_rm(a.str("account").as_deref(), &label)
                    .map_err(vault_err)?;
                Ok(json!({"removed": label}))
            })
        },
    );

    r.register(
        FnDesc::new("secret.forget_derived", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Forgets the values scripts derived from secrets and sent (a hex or base64 of a vault value), kept so every output masks them. Recorded traffic holding them shows them again: a reveal (audited; refused under vault.reveal=never).")
            .returns("map"),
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
            .doc("The plaintext of a vault reference (`acct:NAME.password`, `secret:LABEL`, `secret:ACCOUNT/LABEL`). Audited. This is what Secret.reveal() calls.")
            .arg("ref", "string", "vault reference")
            .returns("map"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("vault.reveal", &v);
                let r = a.req_str("ref")?;
                let (kind, arg) = r.split_once(':').ok_or_else(|| CallError::usage("ref: acct:NAME.FIELD or secret:LABEL"))?;
                let resolved = cx
                    .d
                    .vault
                    .resolve(kind, arg)
                    .ok_or_else(|| CallError::usage("ref: acct:… or secret:…"))?
                    .map_err(CallError::not_found)?;
                audit_reveal(&cx, &r);
                Ok(json!({"value": resolved.value}))
            })
        },
    );
    r.register(
        FnDesc::new("vault.status", Effect::Reads)
            .doc("Vault path, sealing state, whether the key is loaded, and counts.")
            .returns("map"),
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
            .doc("Reveals, exports and forges, newest first.")
            .returns("map")
            .opts(&[("limit", "int", "rows (default 50)")]),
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
            .doc("Turns on AES-256-GCM sealing of secrets, OTP seeds and passkey keys. The key comes from KAGE_VAULT_KEY or a new _vault/vault.key (0600). Protects backups and disk theft only.")
            .returns("map"),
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
            .doc("Turns sealing off (values stored in plaintext again).")
            .returns("map"),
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
            .doc("Imports accounts from another tool. `fujin`: CSVs exported with psql `\\copy (SELECT * FROM test_accounts) TO 'test_accounts.csv' CSV HEADER` (and task_accounts, mailboxes); sealed `enc:v1:` values open with FUJIN's key (file, hex/base64, or FUJIN_SECRET_KEY). Accounts keep password, TOTP, role and mailbox (fumi addresses; Interactsh mailboxes as restorable sessions). Existing names are skipped.")
            .arg("from", "string", "fujin")
            .returns("map")
            .opts(&[
                ("accounts", "path", "test_accounts.csv"),
                ("task_accounts", "path", "task_accounts.csv"),
                ("mailboxes", "path", "mailboxes.csv"),
                ("key", "file_or_text", "secret.key path, or the key itself (default FUJIN_SECRET_KEY)"),
                ("task", "int", "only accounts of this FUJIN task"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("vault.import", &v);
                if a.req_str("from")? != "fujin" {
                    return Err(CallError::usage("vault import supports: fujin"));
                }
                let read = |k: &str| -> Result<Option<String>, CallError> {
                    a.str(k)
                        .map(|p| {
                            crate::confine::read_confined(&cx.d, &p, MAX_FUJIN_CSV, k)
                                .and_then(|(_, b)| String::from_utf8(b).map_err(|_| CallError::usage(format!("{k} {p}: not UTF-8"))))
                        })
                        .transpose()
                };
                let accounts = read("accounts")?.ok_or_else(|| CallError::usage("missing --accounts test_accounts.csv"))?;
                let key_src = a.str("key").or_else(|| std::env::var("FUJIN_SECRET_KEY").ok());
                let key = match key_src {
                    None => None,
                    Some(k) => {
                        let text = match crate::confine::read_file_or_text(&cx.d, &k, MAX_KEY_FILE, "key")? {
                            Some(b) => String::from_utf8_lossy(&b).into_owned(),
                            None => k,
                        };
                        Some(kage_vault::seal::SealKey::parse(&text).map_err(|_| CallError::usage("the FUJIN key must be 32 bytes, hex or base64"))?)
                    }
                };
                let (ta, mb) = (read("task_accounts")?, read("mailboxes")?);
                let rep = cx
                    .d
                    .vault
                    .import_fujin(
                        &kage_vault::import::FujinExport { accounts_csv: &accounts, task_accounts_csv: ta.as_deref(), mailboxes_csv: mb.as_deref(), task: a.i64("task")? },
                        key.as_ref(),
                    )
                    .map_err(vault_err)?;
                let boxes = super::mail::register_imported(&cx.d, &cx.s.id, &rep.mailboxes)?;
                let _ = cx.d.vault.audit(&cx.s.id, "import", "fujin", false);
                Ok(json!({"accounts": rep.accounts, "skipped": rep.skipped, "mailboxes": boxes}))
            })
        },
    );
    r.register(
        FnDesc::new("otp.code", Effect::Reads)
            .doc("An OTP code from a raw secret (base32 or a Secret): TOTP by default; hotp with `counter`; steam.")
            .arg("secret", "string", "base32 secret")
            .returns("map")
            .opts(&[("kind", "string", "totp, hotp, steam"), ("algorithm", "string", ""), ("digits", "int", ""), ("period", "int", ""), ("t0", "int", ""), ("counter", "int", ""), ("at", "int", "unix time")]),
        |_cx: Cx, v| async move {
            let a = Args::new("otp.code", &v);
            let key = otp::base32_decode(&a.req_str("secret")?).ok_or_else(|| CallError::usage("secret is not base32"))?;
            let mut spec = OtpSpec { secret: key, ..OtpSpec::default() };
            apply_otp_params(&a, &mut spec)?;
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
            .doc("Creates a software passkey for an account and RP: ES256 (default), EdDSA or RS256; discoverable; BE/BS flags; chosen AAGUID, credential id, user handle; counter N or none.")
            .arg("account", "string", "account name")
            .returns("map")
            .opts(&[
                ("rp", "string", "RP id (domain)"),
                ("alg", "string", "es256, eddsa, rs256"),
                ("discoverable", "bool", "resident key (default true)"),
                ("be", "bool", "backup eligible"),
                ("bs", "bool", "backup state"),
                ("aaguid", "string", "16 bytes hex"),
                ("cred_id", "string", "credential id (hex: or base64url)"),
                ("user_handle", "string", "user handle (hex: or base64url)"),
                ("user_name", "string", "user name"),
                ("counter", "string", "initial counter, or none"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("passkey.new", &v);
                let account = a.req_str("account")?;
                let rp = a.req_str("rp")?;
                let sign_count = match a.str("counter").as_deref() {
                    None => Some(0),
                    Some("none") => None,
                    Some(n) => Some(n.parse().map_err(|_| CallError::usage("counter: N or none"))?),
                };
                let p = cx
                    .d
                    .vault
                    .passkey_new(&NewPasskey {
                        account: account.clone(),
                        rp_id: rp.clone(),
                        alg: Alg::parse(&a.str_or("alg", "es256")).ok_or_else(|| CallError::usage("alg: es256, eddsa or rs256"))?,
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
            .doc("Passkeys, optionally of one account or RP.")
            .returns("map")
            .opts(&[("account", "string", ""), ("rp", "string", "")]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("passkey.ls", &v);
                let list =
                    cx.d.vault
                        .passkey_ls(a.str("account").as_deref(), a.str("rp").as_deref())
                        .map_err(vault_err)?;
                Ok(json!({"items": list.iter().map(passkey_summary).collect::<Vec<_>>()}))
            })
        },
    );
    r.register(
        FnDesc::new("passkey.register", Effect::Mutates)
            .doc("A registration response (navigator.credentials.create JSON) for a passkey: origin and challenge from the RP; overrides for flags (UP,UV,BE,BS,AT), rp_id_hash, raw client_data, type, cross_origin, top_origin; attestation none or packed (self).")
            .arg("passkey", "string", "passkey id, handle, or account (+ rp)")
            .returns("map")
            .opts(&[
                ("rp", "string", "RP id when selecting by account"),
                ("origin", "string", "https://… origin"),
                ("challenge", "string", "base64url challenge"),
                ("attestation", "string", "none or packed"),
                ("flags", "string", "UP,UV,BE,BS,AT,ED or 0xNN"),
                ("rp_id_hash", "string", "32 bytes hex/base64url"),
                ("client_data", "string", "raw clientDataJSON"),
                ("type", "string", "client data type"),
                ("cross_origin", "bool", ""),
                ("top_origin", "string", ""),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("passkey.register", &v);
                let p = find_passkey(&cx.d.vault, &a, "passkey")?;
                cx.d.vault.passkey_register(&p, &ceremony(&a)?).map_err(vault_err)
            })
        },
    );
    r.register(
        FnDesc::new("passkey.sign", Effect::Mutates)
            .doc("An assertion (navigator.credentials.get JSON) ready to POST to the RP. `counter`: +1 (default), keep, or N (rollback/jump; stored). Overrides as passkey.register plus user_handle.")
            .arg("passkey", "string", "passkey id, handle, or account (+ rp)")
            .returns("map")
            .opts(&[
                ("rp", "string", "RP id when selecting by account"),
                ("origin", "string", "https://… origin"),
                ("challenge", "string", "base64url challenge"),
                ("counter", "string", "+1, keep or N"),
                ("flags", "string", "UP,UV,BE,BS or 0xNN"),
                ("rp_id_hash", "string", "32 bytes hex/base64url"),
                ("client_data", "string", "raw clientDataJSON"),
                ("type", "string", "client data type"),
                ("cross_origin", "bool", ""),
                ("top_origin", "string", ""),
                ("user_handle", "string", "returned userHandle (swap tests)"),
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
            .doc("Edits stored passkey state: sign_count (N or none), be, bs, key (PKCS#8 base64/hex), user_handle, cred_id, aaguid, rp, user_name, discoverable.")
            .arg("passkey", "string", "passkey id or handle")
            .returns("map")
            .opts(&[("sign_count", "string", "N or none"), ("be", "bool", ""), ("bs", "bool", ""), ("key", "string", "PKCS#8"), ("alg", "string", "with key"), ("user_handle", "string", ""), ("cred_id", "string", ""), ("aaguid", "string", ""), ("rp", "string", ""), ("user_name", "string", ""), ("discoverable", "bool", "")]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("passkey.set", &v);
                let mut p = find_passkey(&cx.d.vault, &a, "passkey")?;
                match a.str("sign_count").as_deref() {
                    None => {}
                    Some("none") => p.sign_count = None,
                    Some(n) => p.sign_count = Some(n.parse().map_err(|_| CallError::usage("sign_count: N or none"))?),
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
                        Some(s) => Alg::parse(&s).ok_or_else(|| CallError::usage("alg"))?,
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
            .doc("Exports a passkey: pkcs8 (private key), jwk (public + kage_pkcs8) or cose (public). Audited.")
            .arg("passkey", "string", "passkey id or handle")
            .returns("map")
            .opts(&[("format", "string", "pkcs8, jwk, cose")]),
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
            .doc("Imports a passkey from a PKCS#8 key (base64/hex) with its credential id, user handle and counter.")
            .arg("account", "string", "account name")
            .returns("map")
            .opts(&[("rp", "string", ""), ("pkcs8", "string", "private key"), ("alg", "string", "es256, eddsa, rs256"), ("cred_id", "string", ""), ("user_handle", "string", ""), ("counter", "string", "N or none")]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("passkey.import", &v);
                let account = a.req_str("account")?;
                let key = bytes_arg(&a, "pkcs8")?.ok_or_else(|| CallError::usage("missing argument `pkcs8`"))?;
                let sign_count = match a.str("counter").as_deref() {
                    None => Some(0),
                    Some("none") => None,
                    Some(n) => Some(n.parse().map_err(|_| CallError::usage("counter: N or none"))?),
                };
                let p = cx
                    .d
                    .vault
                    .passkey_new(&NewPasskey {
                        account,
                        rp_id: a.req_str("rp")?,
                        alg: Alg::parse(&a.str_or("alg", "es256")).ok_or_else(|| CallError::usage("alg"))?,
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
            .doc("Signs arbitrary authenticatorData ‖ clientDataHash with a passkey's key. Audited.")
            .arg("passkey", "string", "passkey id or handle")
            .returns("map")
            .opts(&[("auth_data", "string", "hex or base64url"), ("client_data_hash", "string", "32 bytes hex or base64url")]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("passkey.forge", &v);
                let p = find_passkey(&cx.d.vault, &a, "passkey")?;
                let ad = bytes_arg(&a, "auth_data")?.ok_or_else(|| CallError::usage("missing auth_data"))?;
                let h = bytes_arg(&a, "client_data_hash")?.ok_or_else(|| CallError::usage("missing client_data_hash"))?;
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
            .doc("Deletes a passkey.")
            .arg("passkey", "string", "passkey id or handle")
            .returns("map"),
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
    use super::*;

    #[test]
    fn patch_of_clears_with_empty_strings() {
        let v = json!({"name": "a", "notes": "", "email": ""});
        let p = patch_of(&Args::new("account.set", &v));
        assert_eq!(p.notes.as_deref(), Some(""));
        assert_eq!(p.email.as_deref(), Some(""));
        assert_eq!(p.role, None);
    }
}

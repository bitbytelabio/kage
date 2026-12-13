//! The WebAuthn bridge: a CDP virtual authenticator per page target, preloaded with vault
//! passkeys, whose `credentialAdded/Asserted/Updated/Deleted` events flow back to the vault
//! (so the browser and `kage passkey sign` share one counter).
//!
//! The CDP parameters and the event mapping are pure; `install` and `set_presence` send them
//! over a running profile (`engine` feature).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};

#[cfg(feature = "engine")]
use crate::{Result, Running};

/// A credential as the CDP `WebAuthn.Credential` carries it (ES256, PKCS#8 private key).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VirtualCredential {
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub user_handle: Vec<u8>,
    pub user_name: String,
    pub private_key_pkcs8: Vec<u8>,
    pub sign_count: u32,
    pub resident: bool,
    pub be: bool,
    pub bs: bool,
}

impl VirtualCredential {
    /// The `WebAuthn.addCredential` parameter.
    pub fn to_cdp(&self) -> Value {
        let mut v = json!({
            "credentialId": B64.encode(&self.credential_id),
            "isResidentCredential": self.resident,
            "rpId": self.rp_id,
            "privateKey": B64.encode(&self.private_key_pkcs8),
            "signCount": self.sign_count,
            "backupEligibility": self.be,
            "backupState": self.bs,
        });
        if !self.user_handle.is_empty() {
            v["userHandle"] = json!(B64.encode(&self.user_handle));
        }
        if !self.user_name.is_empty() {
            v["userName"] = json!(self.user_name);
        }
        v
    }

    /// Parses a CDP `WebAuthn.Credential`.
    pub fn from_cdp(v: &Value) -> Option<Self> {
        let b = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .and_then(|s| B64.decode(s).ok())
        };
        Some(Self {
            credential_id: b("credentialId")?,
            rp_id: v
                .get("rpId")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            user_handle: b("userHandle").unwrap_or_default(),
            user_name: v
                .get("userName")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            private_key_pkcs8: b("privateKey").unwrap_or_default(),
            sign_count: v
                .get("signCount")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(0),
            resident: v
                .get("isResidentCredential")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            be: v
                .get("backupEligibility")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            bs: v
                .get("backupState")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        })
    }
}

/// What an authenticator event asks the vault to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultSync {
    /// A credential registered in the browser.
    Added(VirtualCredential),
    /// An assertion or update moved a counter.
    Counter {
        credential_id: Vec<u8>,
        sign_count: u32,
    },
    Deleted {
        credential_id: Vec<u8>,
    },
}

/// The vault change a CDP authenticator event (`method`, `params`) implies.
pub fn sync_of(method: &str, params: &Value) -> Option<VaultSync> {
    match method {
        "WebAuthn.credentialAdded" => {
            VirtualCredential::from_cdp(&params["credential"]).map(VaultSync::Added)
        }
        "WebAuthn.credentialAsserted" | "WebAuthn.credentialUpdated" => {
            let c = VirtualCredential::from_cdp(&params["credential"])?;
            Some(VaultSync::Counter {
                credential_id: c.credential_id,
                sign_count: c.sign_count,
            })
        }
        "WebAuthn.credentialDeleted" => Some(VaultSync::Deleted {
            credential_id: B64.decode(params["credentialId"].as_str()?).ok()?,
        }),
        _ => None,
    }
}

/// The `options` of `WebAuthn.addVirtualAuthenticator`: a CTAP2.1 internal authenticator
/// with resident keys and user verification, presence simulated when `presence`.
pub fn authenticator_options(presence: bool) -> Value {
    json!({
        "protocol": "ctap2",
        "ctap2Version": "ctap2_1",
        "transport": "internal",
        "hasResidentKey": true,
        "hasUserVerification": true,
        "isUserVerified": true,
        "automaticPresenceSimulation": presence,
        "defaultBackupEligibility": false,
        "defaultBackupState": false,
    })
}

/// The `WebAuthn.addCredential` parameters loading `c` into authenticator `auth_id`.
pub fn add_credential_params(auth_id: &str, c: &VirtualCredential) -> Value {
    json!({"authenticatorId": auth_id, "credential": c.to_cdp()})
}

/// The `WebAuthn.setAutomaticPresenceSimulation` parameters: presence on or off (off: a
/// ceremony waits for a presence that never comes, so nothing is signed or registered).
pub fn presence_params(auth_id: &str, on: bool) -> Value {
    json!({"authenticatorId": auth_id, "enabled": on})
}

/// The `WebAuthn.setResponseOverrideBits` parameters for negative tests: the next ceremonies
/// answer with the UP or UV flag off, or with an invalid signature (all false: no override).
pub fn response_override_bits(
    auth_id: &str,
    bad_up: bool,
    bad_uv: bool,
    bogus_signature: bool,
) -> Value {
    json!({
        "authenticatorId": auth_id,
        "isBadUP": bad_up,
        "isBadUV": bad_uv,
        "isBogusSignature": bogus_signature,
    })
}

/// Enables WebAuthn on a page session, adds the authenticator of [`authenticator_options`]
/// and loads `creds`; returns the authenticator id.
#[cfg(feature = "engine")]
pub async fn install(
    run: &Running,
    session: &str,
    creds: &[VirtualCredential],
    presence: bool,
) -> Result<String> {
    run.call(Some(session), "WebAuthn.enable", json!({"enableUI": false}))
        .await?;
    let r = run
        .call(
            Some(session),
            "WebAuthn.addVirtualAuthenticator",
            json!({"options": authenticator_options(presence)}),
        )
        .await?;
    let id = r["authenticatorId"].as_str().unwrap_or_default().to_owned();
    for c in creds {
        run.call(
            Some(session),
            "WebAuthn.addCredential",
            add_credential_params(&id, c),
        )
        .await?;
    }
    run.authenticators
        .lock()
        .await
        .insert(session.to_owned(), id.clone());
    Ok(id)
}

/// Whether a page on `host` may use the authenticator: `host` is one of `rp_ids` or a
/// subdomain of one (the WebAuthn RP ID rule).
pub fn rp_allowed(host: &str, rp_ids: &[String]) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    rp_ids.iter().any(|rp| {
        let rp = rp.trim_end_matches('.').to_ascii_lowercase();
        !rp.is_empty()
            && (host == rp
                || host
                    .strip_suffix(rp.as_str())
                    .is_some_and(|rest| rest.ends_with('.')))
    })
}

/// Turns the authenticator's simulated user presence on or off for a page session (see
/// [`presence_params`]).
#[cfg(feature = "engine")]
pub async fn set_presence(run: &Running, session: &str, on: bool) -> Result<()> {
    let Some(id) = run.authenticator(session).await else {
        return Ok(());
    };
    run.call(
        Some(session),
        "WebAuthn.setAutomaticPresenceSimulation",
        presence_params(&id, on),
    )
    .await
    .map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rp_ids_match_exact_hosts_and_subdomains() {
        let rps = vec!["t.com".to_owned(), "Login.Example.org".to_owned()];
        for (host, ok) in [
            ("t.com", true),
            ("app.t.com", true),
            ("T.COM.", true),
            ("evilt.com", false),
            ("t.com.evil", false),
            ("login.example.org", true),
            ("example.org", false),
            ("", false),
        ] {
            assert_eq!(rp_allowed(host, &rps), ok, "{host}");
        }
        assert!(!rp_allowed("t.com", &[String::new()]));
    }

    #[test]
    fn credentials_round_trip_and_events_map_to_vault_changes() {
        let c = VirtualCredential {
            credential_id: vec![1, 2, 3],
            rp_id: "t.com".into(),
            user_handle: b"u1".to_vec(),
            private_key_pkcs8: vec![9; 8],
            sign_count: 4,
            resident: true,
            ..VirtualCredential::default()
        };
        assert_eq!(VirtualCredential::from_cdp(&c.to_cdp()).as_ref(), Some(&c));
        assert_eq!(
            sync_of(
                "WebAuthn.credentialAdded",
                &json!({"credential": c.to_cdp()})
            ),
            Some(VaultSync::Added(c.clone()))
        );
        let mut used = c.clone();
        used.sign_count = 5;
        assert_eq!(
            sync_of(
                "WebAuthn.credentialAsserted",
                &json!({"credential": used.to_cdp()})
            ),
            Some(VaultSync::Counter {
                credential_id: vec![1, 2, 3],
                sign_count: 5
            })
        );
        assert_eq!(
            sync_of(
                "WebAuthn.credentialDeleted",
                &json!({"credentialId": "AQID"})
            ),
            Some(VaultSync::Deleted {
                credential_id: vec![1, 2, 3]
            })
        );
        assert_eq!(sync_of("Page.loadEventFired", &json!({})), None);
    }

    #[test]
    fn cdp_parameters() {
        let c = VirtualCredential {
            credential_id: vec![1, 2, 3],
            rp_id: "t.com".into(),
            ..VirtualCredential::default()
        };
        assert_eq!(
            add_credential_params("a1", &c),
            json!({"authenticatorId": "a1", "credential": c.to_cdp()})
        );
        let off = authenticator_options(false);
        assert_eq!(off["automaticPresenceSimulation"], false);
        assert_eq!(off["protocol"], "ctap2");
        let on = authenticator_options(true);
        assert_eq!(on["automaticPresenceSimulation"], true);
        assert_eq!(
            presence_params("a1", true),
            json!({"authenticatorId": "a1", "enabled": true})
        );
        assert_eq!(
            response_override_bits("a1", true, false, true),
            json!({
                "authenticatorId": "a1",
                "isBadUP": true,
                "isBadUV": false,
                "isBogusSignature": true,
            })
        );
    }
}

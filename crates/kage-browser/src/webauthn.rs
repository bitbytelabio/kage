//! The WebAuthn bridge: a CDP virtual authenticator per page target, preloaded with vault
//! passkeys, whose `credentialAdded/Asserted/Updated/Deleted` events flow back to the vault
//! (so the browser and `kage passkey sign` share one counter).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};

use crate::{CdpEvent, Result, Running};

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

/// The vault change an authenticator event implies.
pub fn sync_of(ev: &CdpEvent) -> Option<VaultSync> {
    match ev.method.as_str() {
        "WebAuthn.credentialAdded" => {
            VirtualCredential::from_cdp(&ev.params["credential"]).map(VaultSync::Added)
        }
        "WebAuthn.credentialAsserted" | "WebAuthn.credentialUpdated" => {
            let c = VirtualCredential::from_cdp(&ev.params["credential"])?;
            Some(VaultSync::Counter {
                credential_id: c.credential_id,
                sign_count: c.sign_count,
            })
        }
        "WebAuthn.credentialDeleted" => Some(VaultSync::Deleted {
            credential_id: B64.decode(ev.params["credentialId"].as_str()?).ok()?,
        }),
        _ => None,
    }
}

/// Enables WebAuthn on a page session, adds a CTAP2.1 internal authenticator (resident keys,
/// user verification, automatic presence) and loads `creds`; returns the authenticator id.
pub async fn install(run: &Running, session: &str, creds: &[VirtualCredential]) -> Result<String> {
    run.call(Some(session), "WebAuthn.enable", json!({"enableUI": false}))
        .await?;
    let r = run
        .call(
            Some(session),
            "WebAuthn.addVirtualAuthenticator",
            json!({"options": {
                "protocol": "ctap2",
                "ctap2Version": "ctap2_1",
                "transport": "internal",
                "hasResidentKey": true,
                "hasUserVerification": true,
                "isUserVerified": true,
                "automaticPresenceSimulation": true,
                "defaultBackupEligibility": false,
                "defaultBackupState": false,
            }}),
        )
        .await?;
    let id = r["authenticatorId"].as_str().unwrap_or_default().to_owned();
    for c in creds {
        run.call(
            Some(session),
            "WebAuthn.addCredential",
            json!({"authenticatorId": id, "credential": c.to_cdp()}),
        )
        .await?;
    }
    run.authenticators
        .lock()
        .await
        .insert(session.to_owned(), id.clone());
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let ev = |m: &str, p: Value| CdpEvent {
            method: m.into(),
            params: p,
            session_id: None,
        };
        assert_eq!(
            sync_of(&ev(
                "WebAuthn.credentialAdded",
                json!({"credential": c.to_cdp()})
            )),
            Some(VaultSync::Added(c.clone()))
        );
        let mut used = c.clone();
        used.sign_count = 5;
        assert_eq!(
            sync_of(&ev(
                "WebAuthn.credentialAsserted",
                json!({"credential": used.to_cdp()})
            )),
            Some(VaultSync::Counter {
                credential_id: vec![1, 2, 3],
                sign_count: 5
            })
        );
        assert_eq!(
            sync_of(&ev(
                "WebAuthn.credentialDeleted",
                json!({"credentialId": "AQID"})
            )),
            Some(VaultSync::Deleted {
                credential_id: vec![1, 2, 3]
            })
        );
        assert_eq!(sync_of(&ev("Page.loadEventFired", json!({}))), None);
    }
}

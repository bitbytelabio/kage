//! The stored form of a passkey, shared by the store and the pure passkey authenticator.

use serde::{Deserialize, Serialize};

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

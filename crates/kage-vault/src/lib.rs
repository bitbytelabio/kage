//! kage's vault for security testing.
//!
//! - [`otp`] (always built): HOTP/TOTP/Steam codes with every parameter open.
//! - `otpauth`: `otpauth://` URIs; `qr`: QR enrolment (PNG or JPEG).
//! - `template`: `{{kind:arg}}` placeholders and masked display.
//! - `passkey`: the software passkey authenticator as pure functions over a
//!   `PasskeyRecord`, whose every byte can be overridden.
//! - `store` (all of the above): the SQLite vault (`Vault`) of accounts, secrets, OTP seeds,
//!   recovery codes and passkeys; audit, optional AES-256-GCM sealing, the FUJIN import and
//!   `{{acct:…}}` / `{{secret:…}}` resolution. `bundle`: `.kpack` account bundles.
//!
//! Raw read, write and forge access to everything stored is a feature: this is a test
//! harness, not a password manager.

#![forbid(unsafe_code)]

pub mod otp;

#[cfg(feature = "bundle")]
pub mod bundle;
#[cfg(feature = "store")]
pub mod import;
#[cfg(feature = "otpauth")]
pub mod otpauth;
#[cfg(feature = "passkey")]
pub mod passkey;
#[cfg(any(feature = "passkey", feature = "store"))]
mod record;
#[cfg(feature = "store")]
pub mod seal;
#[cfg(feature = "store")]
mod store;
#[cfg(feature = "template")]
pub mod template;
#[cfg(any(feature = "passkey", feature = "store"))]
mod util;

#[cfg(any(feature = "passkey", feature = "store"))]
pub use record::PasskeyRecord;
#[cfg(feature = "store")]
pub use store::*;
#[cfg(feature = "template")]
pub use template::mask;
#[cfg(any(feature = "passkey", feature = "store"))]
pub use util::{Result, VaultError, gen_password, random_bytes};

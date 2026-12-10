//! kage's vault for security testing.
//!
//! - [`otp`] (always built): HOTP/TOTP/Steam codes with every parameter open.
//! - With the `store` feature: the SQLite vault ([`Vault`]) of accounts, secrets, OTP seeds,
//!   recovery codes and passkeys; `otpauth://` URIs and QR enrolment; the software passkey
//!   authenticator ([`passkey`]) whose every byte can be overridden; masked display, audit,
//!   optional AES-256-GCM sealing and `{{acct:…}}` / `{{secret:…}}` placeholders.
//!
//! Raw read, write and forge access to everything stored is a feature: this is a test
//! harness, not a password manager.

#![forbid(unsafe_code)]

pub mod otp;

#[cfg(feature = "store")]
pub mod bundle;
#[cfg(feature = "store")]
pub mod import;
#[cfg(feature = "store")]
pub mod otpauth;
#[cfg(feature = "store")]
pub mod passkey;
#[cfg(feature = "store")]
pub mod seal;
#[cfg(feature = "store")]
mod store;
#[cfg(feature = "store")]
pub mod template;

#[cfg(feature = "store")]
pub use store::*;

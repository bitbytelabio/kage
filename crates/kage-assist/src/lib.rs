//! Assistants for test flows that are not HTTP traffic themselves:
//!
//! - [`captcha`]: a 2Captcha API v2 client (`createTask` → `getTaskResult`, reports), widget
//!   detection in HTML (sitekeys of reCAPTCHA, Turnstile, FunCaptcha, GeeTest v4, …) and the
//!   task objects for token and image captchas.
//! - [`mail`]: parsing of received mail into text, links and likely verification codes, and a
//!   client of the fumi Pull API (read-only cursor mode, or per-consumer acknowledgements
//!   when the server reports `api >= 2`).

#![forbid(unsafe_code)]

pub mod captcha;
pub mod mail;

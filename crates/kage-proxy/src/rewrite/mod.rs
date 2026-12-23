//! Rewrite rules and tamper hooks applied to proxied flows.

pub(crate) mod cover;
pub(crate) mod edits;
pub(crate) mod escapes;
pub(crate) mod flow;
pub(crate) mod holes;
pub(crate) mod hooks;
pub(crate) mod mask;
pub(crate) mod parts;
pub(crate) mod secrets;
pub(crate) mod unmask;

//! The request and response a hook reads and rewrites.

use std::collections::BTreeMap;

/// Header map as hooks see it: name to values.
pub type Headers = BTreeMap<String, Vec<String>>;

/// The proxied request a hook sees.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Request {
    pub scheme: String,
    pub host: String,
    pub port: String,
    pub method: String,
    pub path: String,
    pub raw_query: String,
    pub headers: Headers,
    pub body: Vec<u8>,
}

/// The proxied response a hook sees.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Response {
    pub status: i64,
    pub headers: Headers,
    pub body: Vec<u8>,
}

/// One WebSocket message a `ws_message` hook sees.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WsMessage {
    /// Sent by the client (`c2s`), else by the server (`s2c`).
    pub from_client: bool,
    pub binary: bool,
    pub body: Vec<u8>,
    /// The hook called `msg.drop()`: the message is not forwarded.
    pub dropped: bool,
}

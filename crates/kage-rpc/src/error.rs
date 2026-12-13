//! Kage errors over gRPC: a stable code, a message, a hint and the CLI exit code, carried in
//! `kage-*` metadata of a `tonic::Status`.

use std::fmt;

use tonic::metadata::{MetadataMap, MetadataValue};
use tonic::{Code, Status};

/// CLI exit codes (the output contract).
pub mod exit {
    pub const OK: u8 = 0;
    /// Runtime error.
    pub const RUNTIME: u8 = 1;
    /// Usage error.
    pub const USAGE: u8 = 2;
    pub const NOT_FOUND: u8 = 3;
    /// `kaged` unavailable, protocol mismatch, or a refused lifecycle action.
    pub const DAEMON: u8 = 4;
    /// The wait elapsed; the operation is still running (not a failure).
    pub const PENDING: u8 = 5;
    /// Script compile or runtime error.
    pub const SCRIPT: u8 = 6;
    /// A budget was exhausted (operations, deadline, requests, captcha cap).
    pub const BUDGET: u8 = 7;
    pub const CANCELLED: u8 = 8;
    /// The vault is sealed and its key is unavailable.
    pub const SEALED: u8 = 9;
}

/// A kage error as it crosses the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcError {
    /// Stable machine code, e.g. `not_found`, `budget`, `usage`.
    pub code: String,
    pub message: String,
    /// The next step to take; may be empty.
    pub hint: String,
    /// CLI exit code ([`exit`]).
    pub exit: u8,
}

impl RpcError {
    pub fn new(code: impl Into<String>, message: impl Into<String>, exit: u8) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            hint: String::new(),
            exit,
        }
    }

    #[must_use]
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = hint.into();
        self
    }

    /// The gRPC status carrying this error.
    pub fn to_status(&self) -> Status {
        let code = match self.exit {
            exit::USAGE => Code::InvalidArgument,
            exit::NOT_FOUND => Code::NotFound,
            exit::DAEMON => Code::FailedPrecondition,
            exit::PENDING => Code::DeadlineExceeded,
            exit::SCRIPT => Code::Aborted,
            exit::BUDGET => Code::ResourceExhausted,
            exit::CANCELLED => Code::Cancelled,
            exit::SEALED => Code::PermissionDenied,
            _ => Code::Internal,
        };
        let mut md = MetadataMap::new();
        md.insert_bin(
            "kage-code-bin",
            MetadataValue::from_bytes(self.code.as_bytes()),
        );
        md.insert_bin(
            "kage-hint-bin",
            MetadataValue::from_bytes(self.hint.as_bytes()),
        );
        md.insert_bin(
            "kage-exit-bin",
            MetadataValue::from_bytes(self.exit.to_string().as_bytes()),
        );
        Status::with_metadata(code, self.message.clone(), md)
    }

    /// Reads a status sent by [`Self::to_status`]; other statuses map by their gRPC code.
    pub fn from_status(st: &Status) -> Self {
        let md = st.metadata();
        let bin = |k: &str| {
            md.get_bin(k)
                .and_then(|v| v.to_bytes().ok())
                .map(|b| String::from_utf8_lossy(&b).into_owned())
        };
        if let Some(code) = bin("kage-code-bin") {
            return Self {
                code,
                message: st.message().to_owned(),
                hint: bin("kage-hint-bin").unwrap_or_default(),
                exit: bin("kage-exit-bin")
                    .and_then(|e| e.parse().ok())
                    .unwrap_or(exit::RUNTIME),
            };
        }
        if st.code() == Code::Unauthenticated {
            return Self::new("unauthenticated", st.message(), exit::DAEMON).with_hint(
                "pass the daemon's token: --token-file <data>/_kaged/control.token or KAGE_REMOTE_TOKEN",
            );
        }
        let (code, exit_code) = match st.code() {
            Code::InvalidArgument => ("usage", exit::USAGE),
            Code::NotFound => ("not_found", exit::NOT_FOUND),
            Code::Unavailable => ("daemon_unavailable", exit::DAEMON),
            Code::Unimplemented => ("protocol", exit::DAEMON),
            Code::ResourceExhausted => ("budget", exit::BUDGET),
            Code::Cancelled => ("cancelled", exit::CANCELLED),
            Code::FailedPrecondition => ("failed_precondition", exit::DAEMON),
            Code::PermissionDenied => ("permission_denied", exit::DAEMON),
            Code::DeadlineExceeded => ("deadline", exit::CANCELLED),
            _ => ("runtime", exit::RUNTIME),
        };
        Self::new(code, st.message(), exit_code)
    }
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RpcError {}

impl From<RpcError> for Status {
    fn from(e: RpcError) -> Self {
        e.to_status()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_roundtrip_keeps_code_hint_exit() {
        let e = RpcError::new("budget", "operation limit reached", exit::BUDGET)
            .with_hint("raise --max-ops (≤ 50M)");
        let back = RpcError::from_status(&e.to_status());
        assert_eq!(back, e);
    }

    #[test]
    fn foreign_status_maps_by_grpc_code() {
        let e = RpcError::from_status(&Status::not_found("x"));
        assert_eq!((e.code.as_str(), e.exit), ("not_found", exit::NOT_FOUND));
        for (c, code, ex) in [
            (
                Code::FailedPrecondition,
                "failed_precondition",
                exit::DAEMON,
            ),
            (Code::PermissionDenied, "permission_denied", exit::DAEMON),
            (Code::DeadlineExceeded, "deadline", exit::CANCELLED),
        ] {
            let e = RpcError::from_status(&Status::new(c, "x"));
            assert_eq!((e.code.as_str(), e.exit), (code, ex));
        }
    }
}

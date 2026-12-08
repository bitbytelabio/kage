//! HTTP/3 errors.

use crate::qpack::DecodeError;

#[derive(Debug, thiserror::Error)]
pub enum H3Error {
    #[error("quic connection: {0}")]
    Connection(#[from] quinn::ConnectionError),
    #[error("http/3 protocol error 0x{code:x}: {reason}")]
    Protocol { code: u64, reason: String },
    #[error("stream reset by peer (0x{0:x})")]
    StreamReset(u64),
    #[error("http/3 connection closed")]
    Closed,
    #[error("field section exceeds the size limit")]
    FieldSectionTooLarge,
    #[error("http/3 timed out")]
    Timeout,
    #[error("request body: {0}")]
    Body(String),
}

impl H3Error {
    pub(crate) fn protocol(code: u64, reason: impl Into<String>) -> Self {
        Self::Protocol {
            code,
            reason: reason.into(),
        }
    }
}

impl From<quinn::ReadError> for H3Error {
    fn from(e: quinn::ReadError) -> Self {
        match e {
            quinn::ReadError::Reset(code) => Self::StreamReset(code.into_inner()),
            quinn::ReadError::ConnectionLost(e) => Self::Connection(e),
            quinn::ReadError::ClosedStream | quinn::ReadError::ZeroRttRejected => Self::Closed,
            quinn::ReadError::IllegalOrderedRead => {
                Self::protocol(super::frame::H3_INTERNAL_ERROR, "illegal ordered read")
            }
        }
    }
}

impl From<quinn::WriteError> for H3Error {
    fn from(e: quinn::WriteError) -> Self {
        match e {
            quinn::WriteError::Stopped(code) => Self::StreamReset(code.into_inner()),
            quinn::WriteError::ConnectionLost(e) => Self::Connection(e),
            quinn::WriteError::ClosedStream | quinn::WriteError::ZeroRttRejected => Self::Closed,
        }
    }
}

impl From<quinn::ClosedStream> for H3Error {
    fn from(_: quinn::ClosedStream) -> Self {
        Self::Closed
    }
}

impl From<DecodeError> for H3Error {
    fn from(e: DecodeError) -> Self {
        match e {
            DecodeError::TooLarge => Self::FieldSectionTooLarge,
            DecodeError::Closed => Self::Closed,
            other => Self::protocol(other.code(), other.to_string()),
        }
    }
}

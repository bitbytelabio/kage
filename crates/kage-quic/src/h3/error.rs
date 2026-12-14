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

    /// Returns `(code, reason)` when this error requires closing the HTTP/3 connection
    /// (all protocol errors except stream-level `H3_REQUEST_CANCELLED`, `H3_REQUEST_INCOMPLETE`,
    /// and `H3_MESSAGE_ERROR`).
    pub fn connection_error(&self) -> Option<(u64, &str)> {
        match self {
            Self::Protocol { code, reason }
                if !matches!(
                    *code,
                    super::frame::H3_REQUEST_CANCELLED
                        | super::frame::H3_REQUEST_INCOMPLETE
                        | super::frame::H3_MESSAGE_ERROR
                ) =>
            {
                Some((*code, reason.as_str()))
            }
            _ => None,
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

#[cfg(test)]
mod tests {
    use super::super::frame;
    use super::*;

    #[test]
    fn connection_error_classifies_protocol_and_stream_errors() {
        for code in [
            frame::H3_NO_ERROR,
            frame::H3_GENERAL_PROTOCOL_ERROR,
            frame::H3_INTERNAL_ERROR,
            frame::H3_STREAM_CREATION_ERROR,
            frame::H3_CLOSED_CRITICAL_STREAM,
            frame::H3_FRAME_UNEXPECTED,
            frame::H3_FRAME_ERROR,
            frame::H3_ID_ERROR,
            frame::H3_SETTINGS_ERROR,
            frame::H3_MISSING_SETTINGS,
            0x200,
            0x201,
        ] {
            let err = H3Error::protocol(code, "boom");
            assert_eq!(err.connection_error(), Some((code, "boom")));
        }

        for code in [
            frame::H3_REQUEST_CANCELLED,
            frame::H3_REQUEST_INCOMPLETE,
            frame::H3_MESSAGE_ERROR,
        ] {
            assert_eq!(H3Error::protocol(code, "stream").connection_error(), None);
        }

        assert_eq!(H3Error::StreamReset(0x10c).connection_error(), None);
        assert_eq!(H3Error::Closed.connection_error(), None);
        assert_eq!(H3Error::FieldSectionTooLarge.connection_error(), None);
        assert_eq!(H3Error::Timeout.connection_error(), None);
        assert_eq!(H3Error::Body("err".into()).connection_error(), None);
    }
}

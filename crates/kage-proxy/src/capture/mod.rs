//! Captures beside the buffered MITM path: WebSocket/SSE streams, external exchanges, and the
//! disk tee of streamed proxy bodies.

pub(crate) mod external;
pub(crate) mod spool;
pub(crate) mod stream;

//! HTTP/3 (RFC 9114) client and server with browser-shaped connection start ([`spec`]).

pub mod body;
pub mod client;
pub mod error;
pub mod frame;
pub mod server;
pub mod spec;

pub use body::RecvBody;
pub use client::{ClientDriver, RawResponse, RawStream, ResponseReader, SendRequest, handshake};
pub use error::H3Error;
pub use server::{ResponseSender, ServerConn, accept, default_server_settings};
pub use spec::{ClientH3Capture, ClientSpec, ExtraFrame, SettingEntry, UniKind};

use crate::qpack::Decoder;

/// Copies queued decoder-stream instructions to our QPACK decoder stream until it fails.
pub(crate) async fn decoder_writer(
    decoder: &Decoder,
    mut stream: quinn::SendStream,
) -> Result<(), H3Error> {
    loop {
        decoder.output_ready().await;
        let out = decoder.take_output();
        if !out.is_empty() {
            stream.write_all(&out).await?;
        }
    }
}

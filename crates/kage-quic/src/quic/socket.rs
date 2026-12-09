//! A channel-backed [`quinn::AsyncUdpSocket`]: datagrams come from an mpsc channel and go out
//! through a callback, so quinn can run over SOCKS5 UDP, TPROXY flows, demuxed listeners or
//! in-memory test pairs.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::sync::mpsc;

/// Sends one datagram to a destination.
pub type SendFn = Arc<dyn Fn(SocketAddr, Bytes) + Send + Sync>;

/// See the module docs.
pub struct VirtualSocket {
    local: SocketAddr,
    send: SendFn,
    rx: Mutex<mpsc::UnboundedReceiver<(SocketAddr, Bytes)>>,
}

impl fmt::Debug for VirtualSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VirtualSocket")
            .field("local", &self.local)
            .finish()
    }
}

/// Builds a virtual socket bound to `local`. Push `(source, datagram)` into the returned sender
/// to deliver datagrams; outgoing datagrams call `send`. Dropping the sender leaves the socket
/// silent, so the endpoint idles out.
pub fn virtual_socket(
    local: SocketAddr,
    send: SendFn,
) -> (
    Arc<VirtualSocket>,
    mpsc::UnboundedSender<(SocketAddr, Bytes)>,
) {
    let (tx, rx) = mpsc::unbounded_channel();
    (
        Arc::new(VirtualSocket {
            local,
            send,
            rx: Mutex::new(rx),
        }),
        tx,
    )
}

#[derive(Debug)]
struct AlwaysWritable;

impl UdpPoller for AlwaysWritable {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for VirtualSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(AlwaysWritable)
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let seg = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        for chunk in transmit.contents.chunks(seg) {
            (self.send)(transmit.destination, Bytes::copy_from_slice(chunk));
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut rx = self
            .rx
            .lock()
            .expect("the receiver lock is only held inside poll_recv, which never panics");
        let mut n = 0;
        while n < bufs.len().min(meta.len()) {
            let next = if n == 0 {
                match rx.poll_recv(cx) {
                    Poll::Ready(Some(d)) => d,
                    // A closed channel never delivers again: stay pending until the endpoint idles out.
                    Poll::Ready(None) | Poll::Pending => return Poll::Pending,
                }
            } else {
                match rx.try_recv() {
                    Ok(d) => d,
                    Err(_) => break,
                }
            };
            let (addr, data) = next;
            let len = data.len().min(bufs[n].len());
            bufs[n][..len].copy_from_slice(&data[..len]);
            meta[n] = RecvMeta {
                addr,
                len,
                stride: len,
                ecn: None,
                dst_ip: None,
            };
            n += 1;
        }
        Poll::Ready(Ok(n))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
}

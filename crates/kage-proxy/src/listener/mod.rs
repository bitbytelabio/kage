//! Proxy listeners beside the MITM proxy (Burp "Proxy listeners"): SOCKS5 (TCP and UDP),
//! transparent TCP and UDP, reverse QUIC, WireGuard (mobile devices), and raw stream capture.

pub(crate) mod dns;
#[cfg(target_os = "linux")]
pub(crate) mod local;
pub(crate) mod netstack;
pub(crate) mod quic_reverse;
pub(crate) mod raw_tcp;
pub(crate) mod raw_udp;
pub(crate) mod socks5;
pub(crate) mod socks5_udp;
pub(crate) mod tcp_reverse;
pub(crate) mod transparent;
pub(crate) mod transparent_udp;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod tun;
pub(crate) mod wireguard;

use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

/// The tasks a listener spawned and the UDP sockets its flows share, so a stopped listener can
/// wait until its address is free again.
#[derive(Default)]
pub(crate) struct Tasks {
    handles: Mutex<Vec<JoinHandle<()>>>,
    socks: Mutex<Vec<Weak<UdpSocket>>>,
}

impl Tasks {
    pub(crate) fn push(&self, h: JoinHandle<()>) {
        self.handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(h);
    }

    /// Tracks a UDP socket that flow tasks may still hold after the accept loop ends.
    pub(crate) fn watch(&self, sock: &Arc<UdpSocket>) {
        self.socks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Arc::downgrade(sock));
    }

    /// Waits for the tasks (the listener's stop must have fired) and, for up to two seconds,
    /// for every flow to drop its handle on a watched socket.
    pub(crate) async fn join(&self) {
        let handles = std::mem::take(&mut *self.handles.lock().unwrap_or_else(|e| e.into_inner()));
        for h in handles {
            let _ = h.await;
        }
        let socks = std::mem::take(&mut *self.socks.lock().unwrap_or_else(|e| e.into_inner()));
        for _ in 0..200 {
            if socks.iter().all(|w| w.strong_count() == 0) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

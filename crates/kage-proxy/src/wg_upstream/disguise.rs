//! Makes the TCP packets of the userspace stack look like those of Linux.
//!
//! Targets and their firewalls fingerprint the SYN of a connection (p0f, JA4T). smoltcp's
//! matches no operating system, so without this a tunnel would give kage away although TLS and
//! HTTP/2 mirror a browser. The model is a Linux kernel sending through a WireGuard interface of
//! the same MTU, which is also how the same requests look without a tunnel.

use std::collections::HashMap;
use std::hash::{BuildHasher as _, RandomState};
use std::sync::LazyLock;
use std::time::Instant;

use smoltcp::wire::{
    Icmpv4Message, Icmpv4Packet, Icmpv6Message, Icmpv6Packet, IpAddress, IpProtocol, Ipv4Packet,
    Ipv6Packet, TcpPacket, UdpPacket,
};

const NOP: u8 = 1;
const MSS: u8 = 2;
const WINDOW_SCALE: u8 = 3;
const SACK_PERMITTED: u8 = 4;
const TIMESTAMPS: u8 = 8;
/// Bytes of the timestamps option.
const TIMESTAMPS_LEN: usize = 10;
/// The window scale of Linux with its default `tcp_rmem`.
const SCALE: u8 = 7;

/// The clock of the timestamps option: milliseconds, as in Linux. [`Disguise`] moves it for each
/// target.
pub(super) fn tcp_clock() -> u32 {
    static START: LazyLock<Instant> = LazyLock::new(Instant::now);
    START.elapsed().as_millis() as u32
}

#[derive(Default)]
pub(super) struct Disguise {
    /// Keys what only has to look random: timestamp offsets, packet ids and flow labels.
    secret: RandomState,
    /// The last connection of each local port.
    conns: HashMap<u16, Conn>,
}

struct Conn {
    isn: u32,
    /// The last IPv4 packet id.
    id: u16,
    /// The window scale of the stack.
    scale: u8,
    /// Whether the target scales windows too; without that neither side does.
    scaled: bool,
    /// The target's first sequence number after its SYN.
    start: Option<u32>,
    /// The window of the SYN.
    first: u16,
    /// The largest window announced so far: Linux opens it as data comes in.
    window: u32,
}

impl Conn {
    /// What Linux announces when the stack has a window of `raw` and has received everything
    /// before `ack`: at most what the stack can take.
    fn window(&mut self, raw: u16, ack: u32) -> u16 {
        let received = self.start.map_or(0, |start| ack.wrapping_sub(start));
        let opened = received.saturating_mul(2).saturating_add(self.first.into());
        // Never less than before: `received` starts again after 4 GiB.
        self.window = self.window.max(opened);
        if !self.scaled {
            return self.window.min(raw.into()) as u16;
        }
        let free = (u32::from(raw) << self.scale) >> SCALE;
        free.min(self.window.div_ceil(1 << SCALE)) as u16
    }
}

impl Disguise {
    /// Finishes the IP packet in `packet`: shapes a TCP one, and fills in the IPv4 and TCP
    /// checksums, which the stack leaves out. `false` when it must not be sent.
    pub(super) fn apply(&mut self, packet: &mut [u8]) -> bool {
        match packet.first().map(|b| b >> 4) {
            Some(4) => {
                let mut ip = Ipv4Packet::new_unchecked(packet);
                let (src, dst) = (ip.src_addr().into(), ip.dst_addr().into());
                match ip.next_header() {
                    IpProtocol::Tcp => {
                        let id = self.shape(ip.payload_mut(), src, dst);
                        ip.set_ident(id);
                    }
                    // The stack quotes the packet with a header of its own, which the target can
                    // tell from the one it sent. A firewalled host stays silent as well.
                    IpProtocol::Icmp
                        if Icmpv4Packet::new_unchecked(ip.payload_mut()).msg_type()
                            == Icmpv4Message::DstUnreachable =>
                    {
                        return false;
                    }
                    _ => {}
                }
                ip.fill_checksum();
            }
            Some(6) => {
                let mut ip = Ipv6Packet::new_unchecked(packet);
                let (src, dst) = (ip.src_addr().into(), ip.dst_addr().into());
                let ports = match ip.next_header() {
                    IpProtocol::Tcp => {
                        self.shape(ip.payload_mut(), src, dst);
                        let tcp = TcpPacket::new_unchecked(ip.payload_mut());
                        (tcp.src_port(), tcp.dst_port())
                    }
                    IpProtocol::Udp => {
                        let udp = UdpPacket::new_unchecked(ip.payload_mut());
                        (udp.src_port(), udp.dst_port())
                    }
                    IpProtocol::Icmpv6 => {
                        return Icmpv6Packet::new_unchecked(ip.payload_mut()).msg_type()
                            != Icmpv6Message::DstUnreachable;
                    }
                    _ => return true,
                };
                let label = self.secret.hash_one((dst, ports));
                ip.set_flow_label(label as u32 & 0x000f_ffff);
            }
            _ => {}
        }
        true
    }

    /// Learns from `packet`, which came through the tunnel, how a target answered a SYN.
    pub(super) fn received(&mut self, packet: &[u8]) {
        let segment = match packet.first().map(|b| b >> 4) {
            Some(4) => Ipv4Packet::new_checked(packet)
                .ok()
                .filter(|ip| ip.next_header() == IpProtocol::Tcp)
                .map(|ip| ip.payload()),
            Some(6) => Ipv6Packet::new_checked(packet)
                .ok()
                .filter(|ip| ip.next_header() == IpProtocol::Tcp)
                .map(|ip| ip.payload()),
            _ => None,
        };
        if let Some(Ok(tcp)) = segment.map(TcpPacket::new_checked)
            && tcp.syn()
            && tcp.ack()
            && let Some(conn) = self.conns.get_mut(&tcp.dst_port())
            && conn.start.is_none()
            && tcp.ack_number().0 as u32 == conn.isn.wrapping_add(1)
        {
            conn.start = Some((tcp.seq_number().0 as u32).wrapping_add(1));
            conn.scaled = find(tcp.options(), WINDOW_SCALE).is_some();
        }
    }

    /// Shapes a TCP segment; the IPv4 id of its packet.
    fn shape(&mut self, segment: &mut [u8], src: IpAddress, dst: IpAddress) -> u16 {
        let mut tcp = TcpPacket::new_unchecked(segment);
        // One clock for all targets would tell them that they see the same machine.
        let offset = self.secret.hash_one(dst) as u32;
        let (port, seq) = (tcp.src_port(), tcp.seq_number().0 as u32);
        if tcp.syn() && !tcp.ack() {
            if let Some(syn) = Syn::parse(tcp.options_mut()) {
                syn.write(tcp.options_mut(), offset);
                let window = u16::MAX / syn.mss * syn.mss;
                tcp.set_window_len(window);
                // Not for a SYN sent again.
                if self.conns.get(&port).is_none_or(|conn| conn.isn != seq) {
                    let conn = Conn {
                        isn: seq,
                        id: self.secret.hash_one((port, seq)) as u16,
                        scale: syn.scale,
                        scaled: true,
                        start: None,
                        first: window,
                        window: window.into(),
                    };
                    self.conns.insert(port, conn);
                }
            }
        } else {
            shift_timestamp(tcp.options_mut(), offset);
            if !tcp.rst()
                && let Some(conn) = self.conns.get_mut(&port)
            {
                let window = conn.window(tcp.window_len(), tcp.ack_number().0 as u32);
                tcp.set_window_len(window);
            }
        }
        tcp.fill_checksum(&src, &dst);
        // A reset without a connection has the id 0, as in Linux.
        self.conns.get_mut(&port).map_or(0, |conn| {
            conn.id = conn.id.wrapping_add(1);
            conn.id
        })
    }
}

/// What a SYN of the stack announces.
struct Syn {
    mss: u16,
    scale: u8,
    tsval: u32,
}

impl Syn {
    /// `None` when `options` are not the ones the stack always sends; the SYN then stays as it
    /// is.
    fn parse(options: &[u8]) -> Option<Self> {
        if options.len() != 20 {
            return None;
        }
        find(options, SACK_PERMITTED)?;
        let (mss, _) = find(options, MSS)?.split_first_chunk()?;
        let (tsval, _) = find(options, TIMESTAMPS)?.split_first_chunk()?;
        Some(Self {
            mss: Some(u16::from_be_bytes(*mss)).filter(|mss| *mss != 0)?,
            scale: *find(options, WINDOW_SCALE)?.first()?,
            tsval: u32::from_be_bytes(*tsval),
        })
    }

    /// Writes the options in the order of Linux.
    fn write(&self, options: &mut [u8], offset: u32) {
        let [mss_hi, mss_lo] = self.mss.to_be_bytes();
        let [a, b, c, d] = self.tsval.wrapping_add(offset).to_be_bytes();
        let ts = TIMESTAMPS_LEN as u8;
        options.copy_from_slice(&[
            MSS,
            4,
            mss_hi,
            mss_lo,
            SACK_PERMITTED,
            2,
            TIMESTAMPS,
            ts,
            a,
            b,
            c,
            d,
            0,
            0,
            0,
            0,
            NOP,
            WINDOW_SCALE,
            3,
            SCALE,
        ]);
    }
}

/// The value of the option `kind`.
fn find(options: &[u8], kind: u8) -> Option<&[u8]> {
    let at = position(options, kind)?;
    let len = usize::from(*options.get(at + 1)?);
    options.get(at + 2..at + len)
}

fn position(options: &[u8], kind: u8) -> Option<usize> {
    let mut at = 0;
    loop {
        match *options.get(at)? {
            0 => return None,
            NOP => at += 1,
            k if k == kind => return Some(at),
            _ => at += usize::from(*options.get(at + 1)?).max(2),
        }
    }
}

/// Moves the timestamp of a segment by `offset`, behind two NOPs when it is alone, as Linux
/// aligns it.
fn shift_timestamp(options: &mut [u8], offset: u32) {
    let Some(mut at) = position(options, TIMESTAMPS) else {
        return;
    };
    if at == 0 && options.len() == TIMESTAMPS_LEN + 2 {
        options.copy_within(..TIMESTAMPS_LEN, 2);
        options[..2].fill(NOP);
        at = 2;
    }
    if let Some(tsval) = options.get_mut(at + 2..at + 6)
        && let Ok(old) = <[u8; 4]>::try_from(&*tsval)
    {
        let new = u32::from_be_bytes(old).wrapping_add(offset);
        tsval.copy_from_slice(&new.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{IpRepr, TcpControl, TcpRepr, TcpSeqNumber, TcpTimestampRepr};

    use super::*;

    const SRC4: IpAddress = IpAddress::v4(10, 64, 0, 2);
    const DST4: IpAddress = IpAddress::v4(198, 51, 100, 7);
    const SRC6: IpAddress = IpAddress::v6(0xfc00, 0, 0, 0, 0, 0, 0, 2);
    const DST6: IpAddress = IpAddress::v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7);

    /// A TCP packet as the stack writes it, without checksums.
    fn packet(src: IpAddress, dst: IpAddress, syn: bool, mss: u16, payload: &[u8]) -> Vec<u8> {
        let tcp = TcpRepr {
            src_port: 50_000,
            dst_port: 443,
            control: if syn {
                TcpControl::Syn
            } else {
                TcpControl::Psh
            },
            seq_number: TcpSeqNumber(7),
            ack_number: (!syn).then_some(TcpSeqNumber(9)),
            window_len: u16::MAX,
            window_scale: syn.then_some(7),
            max_seg_size: syn.then_some(mss),
            sack_permitted: syn,
            sack_ranges: [None; 3],
            timestamp: Some(TcpTimestampRepr::new(1_000, if syn { 0 } else { 5 })),
            payload,
        };
        let ip = IpRepr::new(src, dst, IpProtocol::Tcp, tcp.buffer_len(), 64);
        let mut out = vec![0; ip.buffer_len()];
        let (none, header) = (ChecksumCapabilities::ignored(), ip.header_len());
        ip.emit(&mut out[..], &none);
        tcp.emit(
            &mut TcpPacket::new_unchecked(&mut out[header..]),
            &src,
            &dst,
            &none,
        );
        out
    }

    fn timestamp(options: &[u8]) -> u32 {
        u32::from_be_bytes(find(options, TIMESTAMPS).unwrap()[..4].try_into().unwrap())
    }

    #[test]
    fn a_syn_has_the_options_and_the_window_of_linux() {
        let mut d = Disguise::default();
        for (src, dst, mss, window, header) in [
            (SRC4, DST4, 1380, 64_860, 20),
            (SRC4, DST4, 1460, 64_240, 20),
            (SRC6, DST6, 1360, 65_280, 40),
        ] {
            let mut p = packet(src, dst, true, mss, b"");
            d.apply(&mut p);
            let tcp = TcpPacket::new_checked(&p[header..]).unwrap();
            assert!(tcp.verify_checksum(&src, &dst));
            assert_eq!(tcp.window_len(), window, "MSS {mss}");
            let o = tcp.options();
            assert_eq!(o[..2], [MSS, 4]);
            assert_eq!(o[2..4], mss.to_be_bytes());
            assert_eq!(o[4..8], [SACK_PERMITTED, 2, TIMESTAMPS, 10]);
            assert_eq!(o[12..], [0, 0, 0, 0, NOP, WINDOW_SCALE, 3, 7]);
        }
    }

    #[test]
    fn ip_headers_are_those_of_linux() {
        let mut d = Disguise::default();
        let mut ids = Vec::new();
        for syn in [true, false, false] {
            let mut p = packet(SRC4, DST4, syn, 1380, b"");
            d.apply(&mut p);
            let ip = Ipv4Packet::new_checked(&p[..]).unwrap();
            assert!(ip.verify_checksum() && ip.dont_frag());
            assert_eq!(ip.hop_limit(), 64);
            ids.push(ip.ident());
        }
        assert_eq!(ids[1], ids[0].wrapping_add(1));
        assert_eq!(ids[2], ids[1].wrapping_add(1));

        let mut label = |syn| {
            let mut p = packet(SRC6, DST6, syn, 1360, b"");
            d.apply(&mut p);
            Ipv6Packet::new_checked(&p[..]).unwrap().flow_label()
        };
        let first = label(true);
        assert_eq!(label(false), first, "one label per connection");
    }

    #[test]
    fn a_target_sees_one_clock_and_another_target_another_one() {
        let mut d = Disguise::default();
        let mut at = |dst, syn| {
            let mut p = packet(SRC4, dst, syn, 1380, b"data");
            d.apply(&mut p);
            let tcp = TcpPacket::new_checked(&p[20..]).unwrap();
            assert!(tcp.verify_checksum(&SRC4, &dst));
            assert_eq!(tcp.payload(), b"data");
            if !syn {
                assert_eq!(tcp.options()[..4], [NOP, NOP, TIMESTAMPS, 10]);
                assert_eq!(tcp.options()[8..], 5u32.to_be_bytes(), "the echo stays");
            }
            timestamp(tcp.options())
        };
        let first = at(DST4, true);
        assert_eq!(at(DST4, false), first);
        assert_ne!(at(IpAddress::v4(198, 51, 100, 8), true), first);
    }

    #[test]
    fn other_packets_only_get_their_checksum() {
        let mut d = Disguise::default();
        let ip = IpRepr::new(SRC4, DST4, IpProtocol::Udp, 12, 64);
        let mut p = vec![0; ip.buffer_len()];
        ip.emit(&mut p[..], &ChecksumCapabilities::ignored());
        let before = p.clone();
        assert!(d.apply(&mut p));
        assert!(Ipv4Packet::new_checked(&p[..]).unwrap().verify_checksum());
        assert_eq!((&p[..10], &p[12..]), (&before[..10], &before[12..]));
        d.apply(&mut []);
    }

    #[test]
    fn a_closed_udp_port_stays_silent() {
        let mut d = Disguise::default();
        for (src, dst, next, unreachable, echo) in [
            (SRC4, DST4, IpProtocol::Icmp, 3, 0),
            (SRC6, DST6, IpProtocol::Icmpv6, 1, 129),
        ] {
            let ip = IpRepr::new(src, dst, next, 48, 64);
            let mut p = vec![0; ip.buffer_len()];
            ip.emit(&mut p[..], &ChecksumCapabilities::ignored());
            p[ip.header_len()] = unreachable;
            assert!(!d.apply(&mut p), "{next}");
            p[ip.header_len()] = echo;
            assert!(d.apply(&mut p), "{next}: a ping is answered");
        }
    }

    /// The window a segment that acknowledges `ack` announces when the stack has `free` bytes.
    fn window(d: &mut Disguise, scale: u8, free: u32, ack: u32) -> u16 {
        let mut p = packet(SRC4, DST4, false, 1380, b"");
        let mut tcp = TcpPacket::new_unchecked(&mut p[20..]);
        tcp.set_window_len((free >> scale).min(65_535) as u16);
        tcp.set_ack_number(TcpSeqNumber(ack as i32));
        d.apply(&mut p);
        TcpPacket::new_checked(&p[20..]).unwrap().window_len()
    }

    #[test]
    fn the_window_opens_as_data_comes_in() {
        const FREE: u32 = 65_535 << 6;
        let start = u32::MAX - 5_000;
        let answer = |scale: Option<u8>| {
            let mut p = packet(DST4, SRC4, true, 1380, b"");
            let mut tcp = TcpPacket::new_unchecked(&mut p[20..]);
            tcp.set_src_port(443);
            tcp.set_dst_port(50_000);
            tcp.set_ack(true);
            tcp.set_seq_number(TcpSeqNumber(start.wrapping_sub(1) as i32));
            tcp.set_ack_number(TcpSeqNumber(8));
            if scale.is_none() {
                let at = position(tcp.options_mut(), WINDOW_SCALE).unwrap();
                tcp.options_mut()[at..at + 3].fill(NOP);
            }
            p
        };
        let mut syn = packet(SRC4, DST4, true, 1380, b"");
        let at = position(&syn[40..], WINDOW_SCALE).unwrap();
        syn[40 + at + 2] = 6;

        let mut d = Disguise::default();
        d.apply(&mut syn.clone());
        d.received(&answer(Some(9)));
        for (received, announced) in [
            (0, 507),
            (13_800, 723),
            // The sequence numbers wrapped.
            (1 << 20, 16_891),
            (3 << 20, 65_535 >> 1),
            // `received` starts again after 4 GiB.
            (0, 65_535 >> 1),
        ] {
            let got = window(&mut d, 6, FREE, start.wrapping_add(received));
            assert_eq!(got, announced, "after {received} bytes");
        }
        let full = window(&mut d, 6, 1_000, start);
        assert_eq!(full, 7, "never more than there is room for");

        // Without scaling the window is in bytes, and the stack drops its scale too.
        let mut d = Disguise::default();
        d.apply(&mut syn);
        d.received(&answer(None));
        assert_eq!(window(&mut d, 0, FREE, start), 64_860);
        assert_eq!(window(&mut d, 0, FREE, start.wrapping_add(9_000)), 65_535);
    }
}

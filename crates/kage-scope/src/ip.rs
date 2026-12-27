//! The address decisions behind [`crate::reserved`] and the CIDR rules, on plain integers and
//! proved with Verus (`cargo verus verify -p kage-scope`).
//!
//! The `spec` functions say what each address class is; the proofs hold for every address and
//! every CIDR. Turning text and [`std::net::IpAddr`] into [`Ip`] is outside the proofs and
//! covered by the tests.

#![allow(
    clippy::manual_range_contains,
    reason = "Verus has no specification for RangeInclusive::contains"
)]

use vstd::prelude::*;

verus! {

/// An address as its integer value.
#[derive(Clone, Copy)]
pub(crate) enum Ip {
    V4(u32),
    V6(u128),
}

/// The non-public destinations a dial policy opens.
#[derive(Clone, Copy)]
pub(crate) struct Opened {
    pub private: bool,
    pub loopback: bool,
}

/// Why no exemption may cover an address.
#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Unspecified,
    Loopback,
    Metadata,
    LinkLocal,
    Multicast,
    Reserved,
    SiteLocal,
}

// Cloud metadata services: 169.254.169.254 (AWS, GCP, Azure, OpenStack), 169.254.170.2 and
// 169.254.170.23 (the credentials of an ECS task and an EKS pod), 100.100.100.200 (Alibaba
// Cloud), 168.63.129.16 (Azure WireServer), 192.0.0.192 (Oracle Cloud); over IPv6 fd00:ec2::254
// (AWS), fd00:ec2::23 (EKS) and fd20:ce::254 (GCP).
pub(crate) const META4_IMDS: u32 = 0xa9fe_a9fe;
pub(crate) const META4_ECS: u32 = 0xa9fe_aa02;
pub(crate) const META4_EKS: u32 = 0xa9fe_aa17;
pub(crate) const META4_ALIBABA: u32 = 0x6464_64c8;
pub(crate) const META4_AZURE: u32 = 0xa83f_8110;
pub(crate) const META4_ORACLE: u32 = 0xc000_00c0;
pub(crate) const META6_AWS: u128 = 0xfd00_0ec2_0000_0000_0000_0000_0000_0254;
pub(crate) const META6_EKS: u128 = 0xfd00_0ec2_0000_0000_0000_0000_0000_0023;
pub(crate) const META6_GCP: u128 = 0xfd20_00ce_0000_0000_0000_0000_0000_0254;

// The /96 prefixes that carry an IPv4 address in their low 32 bits.
pub(crate) const COMPAT: u128 = 0;
pub(crate) const MAPPED: u128 = 0xffff_0000_0000;
pub(crate) const SIIT: u128 = 0xffff_0000_0000_0000;
pub(crate) const NAT64: u128 = 0x0064_ff9b_0000_0000_0000_0000_0000_0000;

// 6to4 (2002::/16, IPv4 in bits 16..48) and Teredo (2001::/32, server IPv4 in bits 32..64,
// inverted client IPv4 in the low 32 bits).
pub(crate) const SIX_TO_FOUR: u128 = 0x2002_0000_0000_0000_0000_0000_0000_0000;
pub(crate) const SIX_TO_FOUR_END: u128 = 0x2002_ffff_ffff_ffff_ffff_ffff_ffff_ffff;
pub(crate) const TEREDO: u128 = 0x2001_0000_0000_0000_0000_0000_0000_0000;
pub(crate) const TEREDO_END: u128 = 0x2001_0000_ffff_ffff_ffff_ffff_ffff_ffff;

pub(crate) const TWO_32: u128 = 0x1_0000_0000;
pub(crate) const TWO_64: u128 = 0x1_0000_0000_0000_0000;
pub(crate) const TWO_80: u128 = 0x1_0000_0000_0000_0000_0000;

// ---------------------------------------------------------------------------------------------
// What the classes are.
// ---------------------------------------------------------------------------------------------

pub(crate) open spec fn is_meta4(a: u32) -> bool {
    a == META4_IMDS || a == META4_ECS || a == META4_EKS || a == META4_ALIBABA || a == META4_AZURE
        || a == META4_ORACLE
}

pub(crate) open spec fn is_meta6(a: u128) -> bool {
    a == META6_AWS || a == META6_EKS || a == META6_GCP
}

pub(crate) open spec fn is_loop4(a: u32) -> bool {
    0x7f00_0000 <= a <= 0x7fff_ffff
}

/// No exemption may cover: 0/8, loopback, link-local, metadata, multicast, 240/4.
pub(crate) open spec fn is_forbidden4(a: u32) -> bool {
    a <= 0x00ff_ffff || is_loop4(a) || 0xa9fe_0000 <= a <= 0xa9fe_ffff || is_meta4(a)
        || 0xe000_0000 <= a
}

/// RFC 1918, CGNAT 100.64/10 and benchmarking 198.18/15: what `allow_private` opens.
pub(crate) open spec fn is_private4(a: u32) -> bool {
    0x0a00_0000 <= a <= 0x0aff_ffff || 0xac10_0000 <= a <= 0xac1f_ffff
        || 0xc0a8_0000 <= a <= 0xc0a8_ffff || 0x6440_0000 <= a <= 0x647f_ffff
        || 0xc612_0000 <= a <= 0xc613_ffff
}

/// IETF protocol assignments, 192.0.0.0/24.
pub(crate) open spec fn is_ietf4(a: u32) -> bool {
    0xc000_0000 <= a <= 0xc000_00ff
}

pub(crate) open spec fn in96(p: u128, a: u128) -> bool {
    p <= a <= p + 0xffff_ffff
}

/// `v4` is in the low 32 bits of `a`, behind the prefix `p`.
pub(crate) open spec fn carries96(p: u128, a: u128, v4: u32) -> bool {
    in96(p, a) && v4 == a - p
}

pub(crate) open spec fn carries_6to4(a: u128, v4: u32) -> bool {
    SIX_TO_FOUR <= a <= SIX_TO_FOUR_END && v4 == (a - SIX_TO_FOUR) / TWO_80 as int
}

/// `v4` is the server or the client of the Teredo address `a`.
pub(crate) open spec fn carries_teredo(a: u128, v4: u32) -> bool {
    TEREDO <= a <= TEREDO_END && (v4 == (a - TEREDO) / TWO_64 as int || v4 == 0xffff_ffff - a
        % TWO_32)
}

/// `v4` is an IPv4 address `a` carries, in any transition or translation format.
pub(crate) open spec fn embeds(a: u128, v4: u32) -> bool {
    (a > 1 && carries96(COMPAT, a, v4)) || carries96(MAPPED, a, v4) || carries96(SIIT, a, v4)
        || carries96(NAT64, a, v4) || carries_6to4(a, v4) || carries_teredo(a, v4)
}

/// ::, ::1, metadata, link-local, site-local, multicast, or carrying a forbidden IPv4 address.
pub(crate) open spec fn is_forbidden6(a: u128) -> bool {
    a <= 1 || is_meta6(a) || 0xfe80_0000_0000_0000_0000_0000_0000_0000 <= a
        || exists|v4: u32| #[trigger] embeds(a, v4) && is_forbidden4(v4)
}

pub(crate) open spec fn is_ula6(a: u128) -> bool {
    0xfc00_0000_0000_0000_0000_0000_0000_0000 <= a <= 0xfdff_ffff_ffff_ffff_ffff_ffff_ffff_ffff
}

/// Every translation, tunnel and discard-only (100::/64) prefix.
pub(crate) open spec fn is_transition6(a: u128) -> bool {
    in96(COMPAT, a) || in96(MAPPED, a) || in96(SIIT, a) || in96(NAT64, a)
        || 0x0064_ff9b_0001_0000_0000_0000_0000_0000 <= a
        <= 0x0064_ff9b_0001_ffff_ffff_ffff_ffff_ffff || SIX_TO_FOUR <= a <= SIX_TO_FOUR_END
        || TEREDO <= a <= TEREDO_END || 0x0100_0000_0000_0000_0000_0000_0000_0000 <= a
        <= 0x0100_0000_0000_0000_ffff_ffff_ffff_ffff
}

pub(crate) open spec fn is_forbidden(ip: Ip) -> bool {
    match ip {
        Ip::V4(a) => is_forbidden4(a),
        Ip::V6(a) => is_forbidden6(a),
    }
}

/// `ip` is a metadata service, directly or in any embedding.
pub(crate) open spec fn is_meta(ip: Ip) -> bool {
    match ip {
        Ip::V4(a) => is_meta4(a),
        Ip::V6(a) => is_meta6(a) || exists|v4: u32| #[trigger] embeds(a, v4) && is_meta4(v4),
    }
}

pub(crate) open spec fn is_loop(ip: Ip) -> bool {
    match ip {
        Ip::V4(a) => is_loop4(a),
        Ip::V6(a) => a == 1,
    }
}

pub(crate) open spec fn is_private(ip: Ip) -> bool {
    match ip {
        Ip::V4(a) => is_private4(a),
        Ip::V6(a) => is_ula6(a),
    }
}

pub(crate) open spec fn is_non_public(ip: Ip) -> bool {
    is_forbidden(ip) || is_private(ip) || match ip {
        Ip::V4(a) => is_ietf4(a),
        Ip::V6(a) => is_transition6(a),
    }
}

/// The IPv4 address behind a 1:1 translation prefix; tunnels stay IPv6.
pub(crate) open spec fn canon(ip: Ip) -> Ip {
    match ip {
        Ip::V4(_) => ip,
        Ip::V6(a) => if in96(COMPAT, a) && a > 1 {
            Ip::V4((a - COMPAT) as u32)
        } else if in96(MAPPED, a) {
            Ip::V4((a - MAPPED) as u32)
        } else if in96(SIIT, a) {
            Ip::V4((a - SIIT) as u32)
        } else if in96(NAT64, a) {
            Ip::V4((a - NAT64) as u32)
        } else {
            ip
        },
    }
}

// ---------------------------------------------------------------------------------------------
// The code.
// ---------------------------------------------------------------------------------------------

fn hits4(lo: u32, hi: u32, net_lo: u32, net_hi: u32) -> (r: bool)
    ensures
        r == (lo <= net_hi && net_lo <= hi),
{
    lo <= net_hi && net_lo <= hi
}

fn hits6(lo: u128, hi: u128, net_lo: u128, net_hi: u128) -> (r: bool)
    ensures
        r == (lo <= net_hi && net_lo <= hi),
{
    lo <= net_hi && net_lo <= hi
}

/// The forbidden class that `lo..=hi` touches; `None` exactly when it touches none.
pub(crate) fn forbidden4(lo: u32, hi: u32) -> (r: Option<Kind>)
    requires
        lo <= hi,
    ensures
        r is None ==> forall|a: u32| lo <= a <= hi ==> !is_forbidden4(a),
        r is Some ==> exists|a: u32| lo <= a <= hi && is_forbidden4(a),
{
    // A witness for the second `ensures`: where the range and the network it hits begin.
    let ghost first = |net: u32| if lo > net { lo } else { net };
    if hits4(lo, hi, 0, 0x00ff_ffff) {
        assert(is_forbidden4(first(0)));
        Some(Kind::Unspecified)
    } else if hits4(lo, hi, META4_ALIBABA, META4_ALIBABA) {
        assert(is_forbidden4(META4_ALIBABA));
        Some(Kind::Metadata)
    } else if hits4(lo, hi, 0x7f00_0000, 0x7fff_ffff) {
        assert(is_forbidden4(first(0x7f00_0000)));
        Some(Kind::Loopback)
    } else if hits4(lo, hi, META4_AZURE, META4_AZURE) || hits4(lo, hi, META4_IMDS, META4_IMDS)
        || hits4(lo, hi, META4_ECS, META4_ECS) || hits4(lo, hi, META4_EKS, META4_EKS) || hits4(
        lo,
        hi,
        META4_ORACLE,
        META4_ORACLE,
    ) {
        assert(is_forbidden4(META4_AZURE) && is_forbidden4(META4_IMDS) && is_forbidden4(META4_ECS)
            && is_forbidden4(META4_EKS) && is_forbidden4(META4_ORACLE));
        Some(Kind::Metadata)
    } else if hits4(lo, hi, 0xa9fe_0000, 0xa9fe_ffff) {
        assert(is_forbidden4(first(0xa9fe_0000)));
        Some(Kind::LinkLocal)
    } else if hits4(lo, hi, 0xe000_0000, 0xefff_ffff) {
        assert(is_forbidden4(first(0xe000_0000)));
        Some(Kind::Multicast)
    } else if hits4(lo, hi, 0xf000_0000, 0xffff_ffff) {
        assert(is_forbidden4(first(0xf000_0000)));
        Some(Kind::Reserved)
    } else {
        None
    }
}

/// [`forbidden4`] of the IPv4 addresses that `lo..=hi` carries behind `p`/96.
fn forbidden_in96(lo: u128, hi: u128, p: u128) -> (r: Option<Kind>)
    requires
        lo <= hi,
        p <= NAT64,
    ensures
        r is None ==> forall|a: u128, v4: u32|
            lo <= a <= hi && #[trigger] carries96(p, a, v4) ==> !is_forbidden4(v4),
        r is Some && lo == hi ==> exists|v4: u32| #[trigger]
            carries96(p, lo, v4) && is_forbidden4(v4),
{
    let end = p + 0xffff_ffff;
    if !hits6(lo, hi, p, end) {
        return None;
    }
    let from = if lo > p { lo } else { p };
    let to = if hi < end { hi } else { end };
    let first = (from - p) as u32;
    let r = forbidden4(first, (to - p) as u32);
    assert(lo == hi ==> carries96(p, lo, first));
    r
}

/// [`forbidden4`] of the IPv4 addresses that `lo..=hi` carries as 6to4.
fn forbidden_6to4(lo: u128, hi: u128) -> (r: Option<Kind>)
    requires
        lo <= hi,
    ensures
        r is None ==> forall|a: u128, v4: u32|
            lo <= a <= hi && #[trigger] carries_6to4(a, v4) ==> !is_forbidden4(v4),
        r is Some && lo == hi ==> exists|v4: u32| #[trigger]
            carries_6to4(lo, v4) && is_forbidden4(v4),
{
    if !hits6(lo, hi, SIX_TO_FOUR, SIX_TO_FOUR_END) {
        return None;
    }
    let from = if lo > SIX_TO_FOUR { lo } else { SIX_TO_FOUR };
    let to = if hi < SIX_TO_FOUR_END { hi } else { SIX_TO_FOUR_END };
    let first = ((from - SIX_TO_FOUR) / TWO_80) as u32;
    let r = forbidden4(first, ((to - SIX_TO_FOUR) / TWO_80) as u32);
    assert(lo == hi ==> carries_6to4(lo, first));
    r
}

/// [`forbidden4`] of the servers and clients of the Teredo addresses in `lo..=hi`.
fn forbidden_teredo(lo: u128, hi: u128) -> (r: Option<Kind>)
    requires
        lo <= hi,
    ensures
        r is None ==> forall|a: u128, v4: u32|
            lo <= a <= hi && #[trigger] carries_teredo(a, v4) ==> !is_forbidden4(v4),
        r is Some && lo == hi ==> exists|v4: u32| #[trigger]
            carries_teredo(lo, v4) && is_forbidden4(v4),
{
    if !hits6(lo, hi, TEREDO, TEREDO_END) {
        return None;
    }
    if lo <= TEREDO && TEREDO_END <= hi {
        return Some(Kind::Reserved);
    }
    let from = if lo > TEREDO { lo } else { TEREDO };
    let to = if hi < TEREDO_END { hi } else { TEREDO_END };
    let first = ((from - TEREDO) / TWO_64) as u32;
    let server = forbidden4(first, ((to - TEREDO) / TWO_64) as u32);
    assert(lo == hi ==> carries_teredo(lo, first));
    if server.is_some() {
        return server;
    }
    // A range past one block of 2^32 addresses holds every client address.
    let (client_lo, client_hi) = if from / TWO_32 == to / TWO_32 {
        (0xffff_ffff - (to % TWO_32) as u32, 0xffff_ffff - (from % TWO_32) as u32)
    } else {
        (0, 0xffff_ffff)
    };
    assert(lo == hi ==> carries_teredo(lo, client_lo));
    forbidden4(client_lo, client_hi)
}

/// The forbidden class of the IPv4 addresses that `lo..=hi` carries in any embedding.
fn forbidden_embedded(lo: u128, hi: u128) -> (r: Option<Kind>)
    requires
        1 < lo <= hi,
    ensures
        r is None ==> forall|a: u128, v4: u32|
            lo <= a <= hi && #[trigger] embeds(a, v4) ==> !is_forbidden4(v4),
        r is Some && lo == hi ==> exists|v4: u32| #[trigger] embeds(lo, v4) && is_forbidden4(v4),
{
    let r = match forbidden_in96(lo, hi, COMPAT) {
        Some(kind) => Some(kind),
        None => match forbidden_in96(lo, hi, MAPPED) {
            Some(kind) => Some(kind),
            None => match forbidden_in96(lo, hi, SIIT) {
                Some(kind) => Some(kind),
                None => match forbidden_in96(lo, hi, NAT64) {
                    Some(kind) => Some(kind),
                    None => match forbidden_6to4(lo, hi) {
                        Some(kind) => Some(kind),
                        None => forbidden_teredo(lo, hi),
                    },
                },
            },
        },
    };
    proof {
        // Each address found above is one that `lo` embeds.
        assert(forall|v4: u32| #[trigger] carries96(COMPAT, lo, v4) ==> embeds(lo, v4));
        assert(forall|v4: u32| #[trigger] carries96(MAPPED, lo, v4) ==> embeds(lo, v4));
        assert(forall|v4: u32| #[trigger] carries96(SIIT, lo, v4) ==> embeds(lo, v4));
        assert(forall|v4: u32| #[trigger] carries96(NAT64, lo, v4) ==> embeds(lo, v4));
        assert(forall|v4: u32| #[trigger] carries_6to4(lo, v4) ==> embeds(lo, v4));
        assert(forall|v4: u32| #[trigger] carries_teredo(lo, v4) ==> embeds(lo, v4));
    }
    r
}

/// The forbidden class that `lo..=hi` touches. `None` proves that no address of the range is
/// forbidden, in any embedding; for a single address the answer is exact.
pub(crate) fn forbidden6(lo: u128, hi: u128) -> (r: Option<Kind>)
    requires
        lo <= hi,
    ensures
        r is None ==> forall|a: u128| lo <= a <= hi ==> !is_forbidden6(a),
        lo == hi ==> (r is Some <==> is_forbidden6(lo)),
{
    if hits6(lo, hi, 0, 0) {
        Some(Kind::Unspecified)
    } else if hits6(lo, hi, 1, 1) {
        Some(Kind::Loopback)
    } else if hits6(lo, hi, META6_AWS, META6_AWS) || hits6(lo, hi, META6_EKS, META6_EKS) || hits6(
        lo,
        hi,
        META6_GCP,
        META6_GCP,
    ) {
        Some(Kind::Metadata)
    } else if hits6(
        lo,
        hi,
        0xfe80_0000_0000_0000_0000_0000_0000_0000,
        0xfebf_ffff_ffff_ffff_ffff_ffff_ffff_ffff,
    ) {
        Some(Kind::LinkLocal)
    } else if hits6(
        lo,
        hi,
        0xfec0_0000_0000_0000_0000_0000_0000_0000,
        0xfeff_ffff_ffff_ffff_ffff_ffff_ffff_ffff,
    ) {
        Some(Kind::SiteLocal)
    } else if hits6(lo, hi, 0xff00_0000_0000_0000_0000_0000_0000_0000, u128::MAX) {
        Some(Kind::Multicast)
    } else {
        forbidden_embedded(lo, hi)
    }
}

/// The forbidden class of one address.
pub(crate) fn forbidden(ip: Ip) -> (r: Option<Kind>)
    ensures
        r is Some <==> is_forbidden(ip),
{
    match ip {
        Ip::V4(a) => forbidden4(a, a),
        Ip::V6(a) => forbidden6(a, a),
    }
}

fn sub96(a: u128, p: u128) -> (r: Option<u32>)
    requires
        p <= NAT64,
    ensures
        r == if in96(p, a) { Some((a - p) as u32) } else { None::<u32> },
{
    if p <= a && a - p <= 0xffff_ffff {
        Some((a - p) as u32)
    } else {
        None
    }
}

/// See [`canon`].
pub(crate) fn canonical(ip: Ip) -> (r: Ip)
    ensures
        r == canon(ip),
{
    let Ip::V6(a) = ip else {
        return ip;
    };
    match sub96(a, COMPAT) {
        Some(v4) if a > 1 => return Ip::V4(v4),
        _ => {},
    }
    if let Some(v4) = sub96(a, MAPPED) {
        return Ip::V4(v4);
    }
    if let Some(v4) = sub96(a, SIIT) {
        return Ip::V4(v4);
    }
    if let Some(v4) = sub96(a, NAT64) {
        return Ip::V4(v4);
    }
    ip
}

fn metadata4(a: u32) -> (r: bool)
    ensures
        r == is_meta4(a),
{
    a == META4_IMDS || a == META4_ECS || a == META4_EKS || a == META4_ALIBABA || a == META4_AZURE
        || a == META4_ORACLE
}

/// Whether `ip` is a metadata service, in any embedding.
pub(crate) fn metadata(ip: Ip) -> (r: bool)
    ensures
        r == is_meta(ip),
{
    let ghost orig = ip;
    match canonical(ip) {
        Ip::V4(v4) => {
            proof {
                if let Ip::V6(a) = orig {
                    assert(embeds(a, v4));
                }
            }
            metadata4(v4)
        },
        Ip::V6(a) => {
            if a == META6_AWS || a == META6_EKS || a == META6_GCP {
                return true;
            }
            if SIX_TO_FOUR <= a && a <= SIX_TO_FOUR_END {
                let v4 = ((a - SIX_TO_FOUR) / TWO_80) as u32;
                assert(embeds(a, v4));
                return metadata4(v4);
            }
            if TEREDO <= a && a <= TEREDO_END {
                let server = ((a - TEREDO) / TWO_64) as u32;
                let client = 0xffff_ffff - (a % TWO_32) as u32;
                assert(embeds(a, server) && embeds(a, client));
                return metadata4(server) || metadata4(client);
            }
            false
        },
    }
}

fn private(ip: Ip) -> (r: bool)
    ensures
        r == is_private(ip),
{
    match ip {
        Ip::V4(a) => {
            hits4(a, a, 0x0a00_0000, 0x0aff_ffff) || hits4(a, a, 0xac10_0000, 0xac1f_ffff)
                || hits4(a, a, 0xc0a8_0000, 0xc0a8_ffff) || hits4(a, a, 0x6440_0000, 0x647f_ffff)
                || hits4(a, a, 0xc612_0000, 0xc613_ffff)
        },
        Ip::V6(a) => hits6(
            a,
            a,
            0xfc00_0000_0000_0000_0000_0000_0000_0000,
            0xfdff_ffff_ffff_ffff_ffff_ffff_ffff_ffff,
        ),
    }
}

/// Whether `ip`, not unwrapped, is anything but a public address.
pub(crate) fn non_public(ip: Ip) -> (r: bool)
    ensures
        r == is_non_public(ip),
{
    if private(ip) || forbidden(ip).is_some() {
        return true;
    }
    match ip {
        Ip::V4(a) => hits4(a, a, 0xc000_0000, 0xc000_00ff),
        Ip::V6(a) => sub96(a, COMPAT).is_some() || sub96(a, MAPPED).is_some() || sub96(
            a,
            SIIT,
        ).is_some() || sub96(a, NAT64).is_some() || hits6(
            a,
            a,
            0x0064_ff9b_0001_0000_0000_0000_0000_0000,
            0x0064_ff9b_0001_ffff_ffff_ffff_ffff_ffff,
        ) || hits6(a, a, SIX_TO_FOUR, SIX_TO_FOUR_END) || hits6(a, a, TEREDO, TEREDO_END) || hits6(
            a,
            a,
            0x0100_0000_0000_0000_0000_0000_0000_0000,
            0x0100_0000_0000_0000_ffff_ffff_ffff_ffff,
        ),
    }
}

/// Whether an outbound dial to `ip` is refused.
pub(crate) fn dial_blocked(ip: Ip, opened: Opened) -> (r: bool)
    ensures
        // No policy opens a metadata service, however the address is written.
        is_meta(ip) ==> r,
        is_loop(canon(ip)) ==> r == !opened.loopback,
        // Forbidden addresses other than loopback stay refused under every policy.
        is_forbidden(canon(ip)) && !is_loop(canon(ip)) ==> r,
        is_non_public(canon(ip)) && !is_forbidden(canon(ip)) ==> r == !(opened.private
            && is_private(canon(ip))),
        !is_non_public(canon(ip)) ==> !r,
{
    proof {
        if is_meta(ip) {
            meta_is_forbidden(ip);
        }
    }
    let addr = canonical(ip);
    let loopback = match addr {
        Ip::V4(a) => hits4(a, a, 0x7f00_0000, 0x7fff_ffff),
        Ip::V6(a) => a == 1,
    };
    if loopback {
        return !opened.loopback;
    }
    if forbidden(addr).is_some() {
        return true;
    }
    non_public(addr) && !(opened.private && private(addr))
}

/// A metadata address stays a forbidden one, and never a loopback one, once unwrapped.
proof fn meta_is_forbidden(ip: Ip)
    requires
        is_meta(ip),
    ensures
        is_forbidden(canon(ip)),
        !is_loop(canon(ip)),
{
    if let Ip::V6(a) = ip {
        if !is_meta6(a) {
            let v4 = choose|v4: u32| #[trigger] embeds(a, v4) && is_meta4(v4);
            assert(embeds(a, v4) && is_forbidden4(v4));
        }
    }
}

// ---------------------------------------------------------------------------------------------
// CIDRs.
// ---------------------------------------------------------------------------------------------

/// `a` and `base` agree on their first `bits` bits.
pub(crate) open spec fn same_net4(base: u32, bits: u32, a: u32) -> bool {
    bits == 0 || a >> (32 - bits) as u32 == base >> (32 - bits) as u32
}

pub(crate) open spec fn same_net6(base: u128, bits: u32, a: u128) -> bool {
    bits == 0 || a >> (128 - bits) as u128 == base >> (128 - bits) as u128
}

/// The first and last address of `base/bits`.
pub(crate) fn net4(base: u32, bits: u32) -> (r: (u32, u32))
    requires
        bits <= 32,
    ensures
        r.0 <= base <= r.1,
        forall|a: u32| r.0 <= a <= r.1 <==> #[trigger] same_net4(base, bits, a),
{
    if bits == 0 {
        return (0, u32::MAX);
    }
    let host = u32::MAX >> (bits - 1) >> 1;
    let lo = base & !host;
    let hi = base | host;
    let ghost b = bits;
    assert(lo <= base <= hi) by (bit_vector)
        requires
            lo == base & !host,
            hi == base | host,
    ;
    assert forall|a: u32| lo <= a <= hi <==> #[trigger] same_net4(base, bits, a) by {
        let s = (32 - bits) as u32;
        assert(lo <= a <= hi <==> a >> s == base >> s) by (bit_vector)
            requires
                1 <= b <= 32,
                s == sub(32, b),
                host == u32::MAX >> sub(b, 1) >> 1u32,
                lo == base & !host,
                hi == base | host,
        ;
    }
    (lo, hi)
}

/// The first and last address of `base/bits`.
pub(crate) fn net6(base: u128, bits: u32) -> (r: (u128, u128))
    requires
        bits <= 128,
    ensures
        r.0 <= base <= r.1,
        forall|a: u128| r.0 <= a <= r.1 <==> #[trigger] same_net6(base, bits, a),
{
    if bits == 0 {
        return (0, u128::MAX);
    }
    let b = bits as u128;
    let host = u128::MAX >> (b - 1) >> 1u128;
    let lo = base & !host;
    let hi = base | host;
    assert(lo <= base <= hi) by (bit_vector)
        requires
            lo == base & !host,
            hi == base | host,
    ;
    assert forall|a: u128| lo <= a <= hi <==> #[trigger] same_net6(base, bits, a) by {
        let s = (128 - bits) as u128;
        assert(lo <= a <= hi <==> a >> s == base >> s) by (bit_vector)
            requires
                1 <= b <= 128,
                s == sub(128, b),
                host == u128::MAX >> sub(b, 1) >> 1u128,
                lo == base & !host,
                hi == base | host,
        ;
    }
    (lo, hi)
}

/// Whether `ip` is in `net/bits`; families never mix.
pub(crate) fn net_contains(net: Ip, bits: u32, ip: Ip) -> (r: bool)
    requires
        bits <= if net is V4 { 32u32 } else { 128u32 },
    ensures
        r == match (net, ip) {
            (Ip::V4(n), Ip::V4(a)) => same_net4(n, bits, a),
            (Ip::V6(n), Ip::V6(a)) => same_net6(n, bits, a),
            _ => false,
        },
{
    match (net, ip) {
        (Ip::V4(n), Ip::V4(a)) => {
            let (lo, hi) = net4(n, bits);
            assert(lo <= a <= hi <==> same_net4(n, bits, a));
            lo <= a && a <= hi
        },
        (Ip::V6(n), Ip::V6(a)) => {
            let (lo, hi) = net6(n, bits);
            assert(lo <= a <= hi <==> same_net6(n, bits, a));
            lo <= a && a <= hi
        },
        _ => false,
    }
}

/// The forbidden class a CIDR touches. `None` proves that an exemption for `net/bits` covers
/// no forbidden address.
pub(crate) fn forbidden_net(net: Ip, bits: u32) -> (r: Option<Kind>)
    requires
        bits <= if net is V4 { 32u32 } else { 128u32 },
    ensures
        r is None ==> match net {
            Ip::V4(n) => forall|a: u32| #[trigger] same_net4(n, bits, a) ==> !is_forbidden4(a),
            Ip::V6(n) => forall|a: u128| #[trigger] same_net6(n, bits, a) ==> !is_forbidden6(a),
        },
{
    match net {
        Ip::V4(n) => {
            let (lo, hi) = net4(n, bits);
            forbidden4(lo, hi)
        },
        Ip::V6(n) => {
            let (lo, hi) = net6(n, bits);
            forbidden6(lo, hi)
        },
    }
}

} // verus!

//! Target normalization and reserved-address checks.

use std::net::{IpAddr, Ipv4Addr};

use kage_scope::{
    TARGET_CIDR, TARGET_DOMAIN, TARGET_IP, Target, is_non_public_addr, normalize_target,
    validate_exemption_host,
};

fn t(kind: &str, host: &str, port: i64) -> Target {
    Target {
        kind: kind.to_string(),
        host: host.to_string(),
        port,
    }
}

#[test]
fn normalize_target_edge_cases() {
    let cases = [
        (
            "HTTPS://App.Example.COM/Admin",
            t(TARGET_DOMAIN, "app.example.com", 443),
        ),
        (
            "https://app.example.com./",
            t(TARGET_DOMAIN, "app.example.com", 443),
        ),
        (
            "https://user:p@ss@app.example.com/x",
            t(TARGET_DOMAIN, "app.example.com", 443),
        ),
        (
            "http://pinned.example@evil.example/",
            t(TARGET_DOMAIN, "evil.example", 80),
        ),
        ("http://[2001:DB8::1]/", t(TARGET_IP, "2001:db8::1", 80)),
        (
            "http://[2001:db8::1]:8443/x",
            t(TARGET_IP, "2001:db8::1", 8443),
        ),
        (
            "http://[::ffff:203.0.113.7]/",
            t(TARGET_IP, "203.0.113.7", 80),
        ),
        ("http://2130706433/", t(TARGET_IP, "127.0.0.1", 80)),
        ("http://0x7f000001/", t(TARGET_IP, "127.0.0.1", 80)),
        ("http://0177.0.0.1/", t(TARGET_IP, "127.0.0.1", 80)),
        ("http://127.1/", t(TARGET_IP, "127.0.0.1", 80)),
        (
            "http://0xa9.254.0xa9fe/",
            t(TARGET_IP, "169.254.169.254", 80),
        ),
        (
            "https://bücher.example/",
            t(TARGET_DOMAIN, "xn--bcher-kva.example", 443),
        ),
        (
            "https://xn--bcher-kva.example/",
            t(TARGET_DOMAIN, "xn--bcher-kva.example", 443),
        ),
        (
            "ws://app.example.com/socket",
            t(TARGET_DOMAIN, "app.example.com", 80),
        ),
        (
            "wss://app.example.com/socket",
            t(TARGET_DOMAIN, "app.example.com", 443),
        ),
        (
            "ftp://files.example.com/pub",
            t(TARGET_DOMAIN, "files.example.com", 21),
        ),
        (
            "https://app.example.com:/",
            t(TARGET_DOMAIN, "app.example.com", 443),
        ),
        (
            "ssh://git.example.com/repo",
            t(TARGET_DOMAIN, "git.example.com", 0),
        ),
        ("fe80::1%eth0", t(TARGET_IP, "fe80::1", 0)),
        ("10.1.2.3/8", t(TARGET_CIDR, "10.0.0.0/8", 0)),
        ("FD00::/8", t(TARGET_CIDR, "fd00::/8", 0)),
        (
            "http://%65vil.example/",
            t(TARGET_DOMAIN, "evil.example", 80),
        ),
        ("http://127.0.0.1%2e/x", t(TARGET_IP, "127.0.0.1", 80)),
        // P1-2: Unicode dot folding & fullwidth digits normalized after IDNA.
        (
            "http://blocked.example。/",
            t(TARGET_DOMAIN, "blocked.example", 80),
        ),
        ("http://10。0。0。5:8080/", t(TARGET_IP, "10.0.0.5", 8080)),
        ("http://１０.０.０.５:8080/", t(TARGET_IP, "10.0.0.5", 8080)),
        ("http://127。1/", t(TARGET_IP, "127.0.0.1", 80)),
    ];
    for (raw, want) in cases {
        let (got, ok) = normalize_target(raw);
        assert!(ok && got == want, "raw={raw:?}: got=({got:?}, {ok})");
    }
    for bad in [
        "",
        "file:///etc/passwd",
        "http:///path",
        "http://app.example.com:99999/",
        "http://app.example.com:http/",
        "http://[::1",
        "10.0.0.0/99",
    ] {
        assert!(!normalize_target(bad).1, "raw={bad:?}");
    }
}

#[test]
fn validate_exemption_host_and_non_public_addrs() {
    for ok in [
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.1",
        "fd00::1",
        "203.0.113.7",
        "2001:db8::1",
        "pypi.org",
        "internal.corp",
        "localhost",
    ] {
        assert!(validate_exemption_host(ok).is_ok(), "{ok} should pass");
    }
    for bad in [
        "169.254.169.254",
        "169.254.170.2",
        "fe80::1",
        "fe80::1%eth0",
        "::ffff:169.254.169.254",
        "fd00:ec2::254",
        "100.100.100.200",
        "127.0.0.1",
        "127.8.8.8",
        "::1",
        "::ffff:127.0.0.1",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "239.255.255.250",
        "ff02::1",
    ] {
        assert!(validate_exemption_host(bad).is_err(), "{bad} must fail");
    }

    // None fails closed as non-public.
    assert!(is_non_public_addr(None));
    assert!(is_non_public_addr(Some(IpAddr::V4(Ipv4Addr::new(
        10, 0, 0, 1
    )))));
    assert!(is_non_public_addr(Some(IpAddr::V4(Ipv4Addr::new(
        169, 254, 169, 254
    )))));
    assert!(!is_non_public_addr(Some(IpAddr::V4(Ipv4Addr::new(
        93, 184, 216, 34
    )))));
}

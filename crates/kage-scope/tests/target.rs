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
        // Backslash is an authority terminator for special schemes (WHATWG URL parity).
        (
            "http://127.0.0.1\\@allowed.example/",
            t(TARGET_IP, "127.0.0.1", 80),
        ),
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
        "http://foo bar/",
        "example.com..",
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
        "10.0.0.0/8",
        "192.168.0.0/16",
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
        "0.0.0.1",
        "::",
        "224.0.0.1",
        "239.255.255.250",
        "255.255.255.255",
        "240.0.0.1",
        "ff02::1",
        "fec0::1",
        "64:ff9b::169.254.169.254",
        "64:ff9b::127.0.0.1",
        "::127.0.0.1",
        "::ffff:0:169.254.169.254",
        "2002:a9fe:a9fe::",
        "2002:7f00:1::",
        "169.254.169.254/32",
        "127.0.0.0/8",
        "0.0.0.0/0",
        "::/0",
        "fe80::/10",
        "64:ff9b::/96",
        "2001:0:101:101::5000:0/100",
    ] {
        assert!(validate_exemption_host(bad).is_err(), "{bad} must fail");
    }

    // None fails closed as non-public.
    assert!(is_non_public_addr(None));
    for non_pub in [
        "10.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.1",
        "198.18.0.1",
        "192.0.0.1",
        "64:ff9b::10.0.0.1",
        "64:ff9b:1::1",
        "2002:0a00:0001::",
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
        "100::1",
    ] {
        let ip: IpAddr = non_pub.parse().expect("valid ip");
        assert!(is_non_public_addr(Some(ip)), "{non_pub} must be non-public");
    }
    assert!(!is_non_public_addr(Some(IpAddr::V4(Ipv4Addr::new(
        93, 184, 216, 34
    )))));
}

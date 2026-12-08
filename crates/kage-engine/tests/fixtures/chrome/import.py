#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["pyyaml"]
# ///
"""Regenerates presets.json: Chromium-family desktop ClientHello / HTTP/2 fixtures.

Primary source: lingulingo/tlsprint preset/data/registry.json (MIT).
Cross-check: lexiforest/curl-impersonate tests/signatures/*.yaml (MIT), matched by major
version (desktop Chrome TLS/h2 is OS-independent). A field that disagrees marks the fixture
`disputed`; the Rust tests skip disputed fixtures.

Run: uv run crates/kage-engine/tests/fixtures/chrome/import.py   (from external/kage)
"""

import base64
import json
import re
import urllib.request
from pathlib import Path

import yaml

TLSPRINT_SHA = "b1c0b5f08cfe9884b71b6478ade3fde8739bacf5"
CURL_IMP_SHA = "5e02a2bc11a4e860df5513388dbac4ec3a870755"
TLSPRINT_URL = (
    f"https://raw.githubusercontent.com/lingulingo/tlsprint/{TLSPRINT_SHA}"
    "/preset/data/registry.json"
)
CURL_IMP_API = (
    "https://api.github.com/repos/lexiforest/curl-impersonate/contents/tests/signatures"
    f"?ref={CURL_IMP_SHA}"
)
CURL_IMP_RAW = (
    f"https://raw.githubusercontent.com/lexiforest/curl-impersonate/{CURL_IMP_SHA}"
    "/tests/signatures/"
)

# curl-impersonate extension names -> IANA codepoints.
EXT_CODES = {
    "server_name": 0,
    "status_request": 5,
    "supported_groups": 10,
    "ec_point_formats": 11,
    "signature_algorithms": 13,
    "application_layer_protocol_negotiation": 16,
    "signed_certificate_timestamp": 18,
    "padding": 21,
    "extended_master_secret": 23,
    "compress_certificate": 27,
    "record_size_limit": 28,
    "delegated_credentials": 34,
    "session_ticket": 35,
    "pre_shared_key": 41,
    "supported_versions": 43,
    "psk_key_exchange_modes": 45,
    "keyshare": 51,
    "key_share": 51,
    "application_settings": 17513,
    "application_settings_new": 17613,
    "trust_anchors": 51764,
    "encrypted_client_hello": 65037,
    "renegotiation_info": 65281,
}


def grease(v: int) -> bool:
    return not isinstance(v, int) or (v & 0x0F0F == 0x0A0A and v >> 8 == v & 0xFF)


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "kage-fixture-import"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read()


def curl_impersonate_by_major() -> dict[str, dict]:
    out: dict[str, dict] = {}
    for entry in json.loads(fetch(CURL_IMP_API)):
        name = entry["name"]
        m = re.match(r"chrome_?(\d+)", name)
        if not m or "android" in name.lower():
            continue
        sig = yaml.safe_load(fetch(CURL_IMP_RAW + name))
        out.setdefault(m.group(1), sig | {"_file": name})
    return out


def cross_check(preset: dict, sig: dict) -> list[str]:
    problems = []
    hello = sig["signature"].get("tls_client_hello", {})
    tls = preset["tls"]
    ours = [c for c in tls["cipher_suites"] if not grease(c)]
    theirs = [c for c in hello.get("ciphersuites", []) if not grease(c)]
    if theirs and ours != theirs:
        problems.append(f"cipher_suites differ: {ours} vs {theirs}")
    their_exts = set()
    for ext in hello.get("extensions", []):
        ty = ext["type"]
        if ty == "GREASE":
            continue
        if ty == "signature_algorithms":
            ours_s = [s for s in tls["signature_algorithms"] if not grease(s)]
            theirs_s = [s for s in ext.get("sig_hash_algs", []) if not grease(s)]
            if ours_s != theirs_s:
                problems.append(f"signature_algorithms differ: {ours_s} vs {theirs_s}")
        code = EXT_CODES.get(ty)
        if code is not None:
            their_exts.add(code)
    our_exts = {e for e in tls["extensions"] if not grease(e)} - {21, 41}
    if not hello.get("partial") and their_exts - {21, 41} != our_exts:
        problems.append(f"extension sets differ: {sorted(our_exts)} vs {sorted(their_exts)}")
    elif their_exts - {21, 41} - our_exts:
        problems.append(f"extensions missing here: {sorted(their_exts - our_exts)}")
    h2 = preset.get("http2") or {}
    for frame in sig["signature"].get("http2", {}).get("frames", []):
        if frame["frame_type"] == "SETTINGS" and h2.get("settings"):
            theirs_set = [[s["key"], s["value"]] for s in frame["settings"]]
            ours_set = [[s["id"], s["value"]] for s in h2["settings"]]
            if theirs_set != ours_set:
                problems.append(f"h2 settings differ: {ours_set} vs {theirs_set}")
        if frame["frame_type"] == "WINDOW_UPDATE" and h2.get("window_update"):
            if frame["window_size_increment"] != h2["window_update"]:
                problems.append("h2 window_update differs")
        if frame["frame_type"] == "HEADERS" and h2.get("pseudo_header_order"):
            if frame.get("pseudo_headers") != h2["pseudo_header_order"]:
                problems.append("h2 pseudo header order differs")
    return problems


def main() -> None:
    registry = json.loads(fetch(TLSPRINT_URL))
    imp = curl_impersonate_by_major()
    fixtures = []
    for p in registry["presets"]:
        if p.get("product") not in ("chrome", "edge", "opera"):
            continue
        if p.get("platform") not in ("windows", "macos", "linux"):
            continue
        tls = p["tls"]
        extra = tls.get("extra_extensions") or {}
        trust_anchors = None
        if "51764" in extra:
            payload = base64.b64decode(extra["51764"])
            trust_anchors = base64.b64encode(payload[2:]).decode()  # drop outer u16 length
        # Edge tracks Chromium's major version; Opera numbers its own releases.
        major = p["version"].split(".")[0] if p["product"] != "opera" else None
        problems = cross_check(p, imp[major]) if major in imp else []
        h2 = p.get("http2") or {}
        fixtures.append(
            {
                "id": p.get("id") or p["key"],
                "key": p["key"],
                "product": p["product"],
                "platform": p["platform"],
                "version": p["version"],
                "source": f"{TLSPRINT_URL}#{p['key']}",
                "cross_check": (
                    f"{CURL_IMP_RAW}{imp[major]['_file']}" if major in imp else None
                ),
                "disputed": bool(problems),
                "dispute": problems,
                "tls": {
                    "legacy_version": tls["legacy_version"],
                    "cipher_suites": tls["cipher_suites"],
                    "extensions": tls["extensions"],
                    "supported_groups": tls.get("supported_groups", []),
                    "supported_versions": tls.get("supported_versions", []),
                    "signature_algorithms": tls.get("signature_algorithms", []),
                    "psk_key_exchange_modes": tls.get("psk_key_exchange_modes", []),
                    "cert_compression": tls.get("cert_compression", []),
                    # Desktop Chromium always offers h2 + http/1.1.
                    "alpn": ["h2", "http/1.1"],
                    "trust_anchors_b64": trust_anchors,
                },
                "http2": {
                    "settings": [[s["id"], s["value"]] for s in h2.get("settings", [])],
                    "window_update": h2.get("window_update", 0),
                    "pseudo_header_order": h2.get("pseudo_header_order", []),
                    "header_priority": h2.get("header_priority"),
                },
                "header_order": (p.get("headers") or {}).get("order", []),
            }
        )
    out = Path(__file__).with_name("presets.json")
    out.write_text(json.dumps(fixtures, indent=1) + "\n")
    disputed = [f["key"] for f in fixtures if f["disputed"]]
    print(f"wrote {len(fixtures)} fixtures to {out}; disputed: {disputed}")


if __name__ == "__main__":
    main()

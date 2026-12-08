#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Live fingerprint oracle: loads tls.peet.ws and scrapfly with the same browser directly and
through a kage proxy, and diffs JA4, JA4_r, peetprint, Akamai HTTP/2 and header order.

With --quic it compares HTTP/3 instead: quic.browserleaks.com loaded by Chrome over QUIC
against `kage fp send --profile <--profile> --http 3` (QUIC JA4, JA4_r, HTTP/3 SETTINGS text and
hash, connection id lengths, cipher suites and extensions). Per-connection values (addresses,
ports, connection ids, RTT, timings, packet layout, randomness) and the User-Agent (headless
Chrome reports HeadlessChrome) are left out.

Usage: uv run scripts/fp-diff.py [--proxy http://127.0.0.1:8788] [--browser PATH]
       uv run scripts/fp-diff.py --quic --profile chrome-158-macos [--kage PATH]
Exit status 1 when any field differs. Needs a Chromium-based browser (headless).
"""

import argparse
import json
import re
import subprocess
import sys
import tempfile

PEET = "https://tls.peet.ws/api/all"
SCRAPFLY = "https://tools.scrapfly.io/api/fp/ja3?extended=1"
DEFAULT_BROWSER = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"


BROWSERLEAKS_QUIC = "https://quic.browserleaks.com/"


def fetch(browser: str, url: str, proxy: str | None, extra: list[str] | None = None) -> dict:
    with tempfile.TemporaryDirectory() as profile:
        args = [
            browser,
            "--headless=new",
            f"--user-data-dir={profile}",
            "--no-first-run",
            "--dump-dom",
        ]
        if proxy:
            args += [f"--proxy-server={proxy}", "--ignore-certificate-errors"]
        args += extra or []
        out = subprocess.run(
            [*args, url], capture_output=True, text=True, timeout=60, check=True
        ).stdout
    return json.loads(re.sub(r"<[^>]*>", "", out))


def peet_fields(d: dict) -> dict:
    headers = next(
        (f["headers"] for f in d["http2"]["sent_frames"] if f["frame_type"] == "HEADERS"),
        [],
    )
    return {
        "ja4": d["tls"]["ja4"],
        "ja4_r": d["tls"]["ja4_r"],
        "peetprint": d["tls"]["peetprint_hash"],
        "akamai": d["http2"]["akamai_fingerprint"],
        "header_order": [h.split(": ", 1)[0] for h in headers],
        "user_agent": d["user_agent"],
    }


def scrapfly_fields(d: dict) -> dict:
    return {"scrapfly_ja4": d.get("ja4"), "scrapfly_ja3n": d.get("ja3n_digest", d.get("ja3n"))}


def quic_fields(d: dict) -> dict:
    tls = d.get("tls", {})
    quic = d.get("quic", {})
    return {
        "ja4": d.get("ja4"),
        "ja4_r": d.get("ja4_r"),
        "h3_text": d.get("h3_text"),
        "h3_hash": d.get("h3_hash"),
        "dcid_length": quic.get("dcid_length"),
        "scid_length": quic.get("scid_length"),
        "cipher_suites": [c.get("id") for c in tls.get("cipher_suites", [])],
        # Chrome permutes extensions per connection: compare the set.
        "extensions": sorted(e.get("id") for e in tls.get("extensions", [])),
    }


def kage_quic(kage: str, profile: str) -> dict:
    with tempfile.TemporaryDirectory() as data:
        out = subprocess.run(
            [kage, "--data", data, "fp", "send", "--profile", profile, "--http", "3", BROWSERLEAKS_QUIC],
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        ).stdout
    return json.loads(out.split("\n", 1)[1])


def diff_rows(rows: dict) -> int:
    (la, a), (lb, b) = rows.items()
    diff = False
    for key in a:
        same = a[key] == b[key]
        diff |= not same
        print(f"{'OK  ' if same else 'DIFF'} {key}: {a[key]}")
        if not same:
            print(f"     {lb}: {b[key]}")
    return 1 if diff else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", default="http://127.0.0.1:8788")
    ap.add_argument("--browser", default=DEFAULT_BROWSER)
    ap.add_argument("--quic", action="store_true", help="compare HTTP/3 (quic.browserleaks.com)")
    ap.add_argument("--profile", default="chrome-158-macos", help="kage profile for --quic")
    ap.add_argument("--kage", default="target/release/kage")
    a = ap.parse_args()
    if a.quic:
        direct = fetch(
            a.browser,
            BROWSERLEAKS_QUIC,
            None,
            ["--origin-to-force-quic-on=quic.browserleaks.com:443"],
        )
        return diff_rows(
            {
                "direct": quic_fields(direct),
                "kage": quic_fields(kage_quic(a.kage, a.profile)),
            }
        )
    rows = {}
    for label, proxy in (("direct", None), ("proxy", a.proxy)):
        rows[label] = peet_fields(fetch(a.browser, PEET, proxy)) | scrapfly_fields(
            fetch(a.browser, SCRAPFLY, proxy)
        )
    return diff_rows(rows)


if __name__ == "__main__":
    sys.exit(main())

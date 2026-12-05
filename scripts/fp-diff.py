#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Live fingerprint oracle: loads tls.peet.ws and scrapfly with the same browser directly and
through a kage proxy, and diffs JA4, JA4_r, peetprint, Akamai HTTP/2 and header order.

Usage: uv run scripts/fp-diff.py [--proxy http://127.0.0.1:8788] [--browser PATH]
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


def fetch(browser: str, url: str, proxy: str | None) -> dict:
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


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", default="http://127.0.0.1:8788")
    ap.add_argument("--browser", default=DEFAULT_BROWSER)
    a = ap.parse_args()
    rows = {}
    for label, proxy in (("direct", None), ("proxy", a.proxy)):
        rows[label] = peet_fields(fetch(a.browser, PEET, proxy)) | scrapfly_fields(
            fetch(a.browser, SCRAPFLY, proxy)
        )
    diff = False
    for key in rows["direct"]:
        same = rows["direct"][key] == rows["proxy"][key]
        diff |= not same
        print(f"{'OK  ' if same else 'DIFF'} {key}: {rows['direct'][key]}")
        if not same:
            print(f"     via proxy: {rows['proxy'][key]}")
    return 1 if diff else 0


if __name__ == "__main__":
    sys.exit(main())

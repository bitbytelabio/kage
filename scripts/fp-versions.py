#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Compares the embedded browser profiles with the current stable browser releases.

One row per target (browser/os): the embedded profile, its major, the stable major and a
status: ok, stale (a newer stable exists), missing (no profile), manual (no stable source;
the hint says where to look) or error (the source failed). Chrome counts a major as stable
only once an active release of it reaches at least 50% rollout; smaller early-stable
rollouts are shown as informational notes rather than stale. Exits 1 when a row is stale,
missing or error. The refresh procedure is docs/browser-profiles.md.

Usage:
  uv run scripts/fp-versions.py [--vphone myphone]
"""

import argparse
import json
import os
import plistlib
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROFILES = ROOT / "crates/kage-engine/profiles"
TARGETS = [
    ("chrome", "macos"),
    ("chrome", "windows"),
    ("chrome", "android"),
    ("edge", "windows"),
    ("firefox", "macos"),
    ("firefox", "windows"),
    ("safari", "macos"),
    ("safari", "ios"),
]
CHROME_PLATFORMS = {"macos": "mac", "windows": "win64", "android": "android"}
SAFARI_IOS_HINT = (
    "Safari major = iOS major of the vphone VM (~/.vphone/machines/<name>/restore-info.json "
    '"ios.version"); new iOS → vphone-cli vm create'
)


def get_json(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": "kage-fp-versions"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.load(resp)


def major(version: str) -> int:
    return int(version.split(".", 1)[0])


def chrome(os_name: str) -> tuple[int, str | None]:
    platform = CHROME_PLATFORMS[os_name]
    data = get_json(
        "https://versionhistory.googleapis.com/v1/chrome/platforms/"
        f"{platform}/channels/stable/versions/all/releases"
        "?filter=endtime=none&order_by=version%20desc&pageSize=50"
    )
    releases = data.get("releases", [])
    if not releases:
        raise ValueError(f"no active chrome/{platform} stable releases")
    # Group rollout fractions per (major, fractionGroup) so split control/rollout rows sum
    # without double-counting across separate groups.
    by_group: dict[tuple[int, str], float] = {}
    for rel in releases:
        m = major(rel["version"])
        g = str(rel.get("fractionGroup", ""))
        by_group[(m, g)] = by_group.get((m, g), 0.0) + float(rel.get("fraction") or 0.0)
    by_major: dict[int, float] = {}
    for (m, _), frac in by_group.items():
        if frac > by_major.get(m, 0.0):
            by_major[m] = frac
    majority = [m for m, frac in by_major.items() if frac >= 0.5]
    stable_major = max(majority) if majority else max(by_major, key=lambda m: (by_major[m], m))
    coming = [(m, frac) for m, frac in by_major.items() if m > stable_major and frac > 0]
    note = None
    if coming:
        nxt, frac = max(coming)
        pct = f"{frac * 100:.2f}".rstrip("0").rstrip(".")
        note = f"next: {nxt} at {pct}% rollout"
    return stable_major, note


def edge() -> int:
    products = get_json("https://edgeupdates.microsoft.com/api/products")
    stable = next(p for p in products if p["Product"] == "Stable")
    return max(
        major(r["ProductVersion"])
        for r in stable["Releases"]
        if r["Platform"] == "Windows" and r["Architecture"] == "x64"
    )


def firefox() -> int:
    data = get_json("https://product-details.mozilla.org/1.0/firefox_versions.json")
    return major(data["LATEST_FIREFOX_VERSION"])


def safari_macos() -> int:
    # The installed Safari is the one a capture on this Mac gets.
    with open("/Applications/Safari.app/Contents/Info.plist", "rb") as f:
        return major(plistlib.load(f)["CFBundleShortVersionString"])


def safari_ios(vm: str) -> int:
    root = Path(os.environ.get("VPHONE_LIBRARY_ROOT", Path.home() / ".vphone/machines"))
    info = json.loads((root / vm / "restore-info.json").read_text())
    return major(info["ios"]["version"])


def stable(browser: str, os_name: str, vm: str | None) -> tuple[int | None, str | None]:
    """The stable major (or None when it has no source) and an optional rollout note."""
    match browser, os_name:
        case "chrome", _:
            return chrome(os_name)
        case "edge", _:
            return edge(), None
        case "firefox", _:
            return firefox(), None
        case "safari", "macos":
            return safari_macos(), None
        case "safari", "ios":
            return (safari_ios(vm) if vm else None), None
    raise ValueError(f"no source for {browser}/{os_name}")


def embedded() -> dict[tuple[str, str], tuple[str, int]]:
    """The newest embedded profile per (browser, os): (id, major)."""
    found: dict[tuple[str, str], tuple[str, int]] = {}
    for f in PROFILES.glob("*.json"):
        p = json.loads(f.read_text())
        key = (p["browser"], p["os"])
        v = int(p["version"])
        if key not in found or v > found[key][1]:
            found[key] = (p["id"], v)
    return found


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--vphone", metavar="NAME", help="vphone VM whose iOS is the Safari target")
    args = ap.parse_args()
    have = embedded()
    rows = []
    for browser, os_name in TARGETS:
        pid, emb = have.get((browser, os_name), ("-", None))
        try:
            latest, note = stable(browser, os_name, args.vphone)
        except Exception as e:  # each row reports its own source failure
            rows.append((f"{browser}/{os_name}", pid, emb, "-", f"error: {e}"))
            continue
        if latest is None:
            status = "missing" if emb is None else "manual"
            status += f" ({SAFARI_IOS_HINT})"
        elif emb is None:
            status = "missing"
        elif emb < latest:
            status = "stale"
        else:
            status = "ok"
        if note:
            status += f" ({note})"
        rows.append((f"{browser}/{os_name}", pid, emb, latest, status))
    print(f"{'target':<16} {'embedded-id':<20} {'embedded':>8} {'stable':>6}  status")
    for target, pid, emb, latest, status in rows:
        emb_s = "-" if emb is None else str(emb)
        latest_s = "-" if latest is None else str(latest)
        print(f"{target:<16} {pid:<20} {emb_s:>8} {latest_s:>6}  {status}")
    bad = any(r[4].split(" ", 1)[0].rstrip(":") in ("stale", "missing", "error") for r in rows)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

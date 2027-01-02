#!/usr/bin/env python3
"""Publishes to crates.io every workspace crate whose version is not there yet.

`cargo publish` orders the crates and waits for the index, but it stops at a version that exists
and at the rate limit (new crates: 5 at once, then one every 10 minutes). This leaves out what is
published and waits for the limit, so a run that failed halfway can be repeated.

The release workflow runs it with a Trusted Publishing token, which cannot create a crate. Publish
the first version of a new crate by hand, with an API token that has the `publish-new` scope, then
add release.yml as the crate's trusted publisher.
"""

import json
import math
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

RETRY_AFTER = re.compile(r"try again after ([^\n.]+GMT)")


def published(name: str, version: str) -> bool:
    """Every name here is over three letters, so the index path is `ab/cd/abcd…`."""
    url = f"https://index.crates.io/{name[:2]}/{name[2:4]}/{name}"
    request = urllib.request.Request(url, headers={"User-Agent": "kage-release (github.com/bitbytelabio/kage)"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return any(json.loads(line)["vers"] == version for line in response)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False
        raise


def publish(names: list[str]) -> tuple[int, str]:
    packages = [arg for name in names for arg in ("-p", name)]
    # CI builds every crate from its package, so there is nothing to verify again here.
    command = ["cargo", "publish", "--locked", "--no-verify", *packages]
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    output = []
    for line in process.stdout:
        print(line, end="", flush=True)
        output.append(line)
    return process.wait(), "".join(output)


def main() -> int:
    metadata = subprocess.check_output(["cargo", "metadata", "--no-deps", "--format-version", "1"])
    crates = {p["name"]: p["version"] for p in json.loads(metadata)["packages"] if p["publish"] is None}
    while todo := [name for name, version in crates.items() if not published(name, version)]:
        print(f"{len(todo)} of {len(crates)} crates to publish: {' '.join(todo)}", flush=True)
        status, output = publish(todo)
        if status == 0:
            return 0
        limit = RETRY_AFTER.search(output)
        if not limit:
            return status
        wait = (parsedate_to_datetime(limit[1]) - datetime.now(timezone.utc)).total_seconds()
        wait = max(30, math.ceil(wait) + 15)
        print(f"rate limit: waiting {wait} s", flush=True)
        time.sleep(wait)
    print("every crate is published")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Update trackers/exodus-trackers.json from the public Exodus Privacy API.

Tracker data from Exodus Privacy (exodus-privacy.eu.org), gathered by Exodus.
API: https://reports.exodus-privacy.eu.org/api/trackers

The script keeps only name, code, net and cats for each tracker, skips entries
with no code signature, sorts by name and writes trackers/exodus-trackers.json.

Usage:
    python3 update_exodus_trackers.py
    python3 update_exodus_trackers.py --input raw_api.json
"""

import argparse
import json
import os
import sys
import urllib.request

API_URL = "https://reports.exodus-privacy.eu.org/api/trackers"
OUT_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "trackers", "exodus-trackers.json"
)


def fetch_raw(url=API_URL):
    request = urllib.request.Request(url, headers={"User-Agent": "safe-install-check"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.loads(response.read().decode("utf-8"))


def trim(raw):
    """Return the trackers as a list trimmed to name, code, net and cats."""
    trackers = raw.get("trackers", raw) if isinstance(raw, dict) else raw
    if isinstance(trackers, dict):
        trackers = trackers.values()
    trimmed = []
    for entry in trackers:
        code = (entry.get("code_signature") or entry.get("code") or "").strip()
        if not code:
            continue
        net = entry.get("network_signature") or entry.get("net") or ""
        cats = entry.get("categories")
        if cats is None:
            cats = entry.get("cats")
        trimmed.append(
            {
                "name": entry.get("name") or "",
                "code": code,
                "net": net,
                "cats": list(cats or []),
            }
        )
    trimmed.sort(key=lambda item: item["name"].lower())
    return trimmed


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input",
        help="Read raw API JSON from this file instead of downloading it.",
    )
    args = parser.parse_args(argv)

    if args.input:
        with open(args.input, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
    else:
        raw = fetch_raw()

    trimmed = trim(raw)
    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
    with open(OUT_PATH, "w", encoding="utf-8") as handle:
        json.dump(trimmed, handle, ensure_ascii=False, separators=(",", ":"))
    print("Wrote %d trackers to %s" % (len(trimmed), OUT_PATH))
    return 0


if __name__ == "__main__":
    sys.exit(main())

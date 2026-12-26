"""Match Exodus Privacy tracker signatures against APK or repo text.

Tracker data from Exodus Privacy (exodus-privacy.eu.org), gathered by Exodus.

The matcher uses plain substring checks on the pieces of each tracker's "code"
signature (pipe-separated class-name strings). Matching is case sensitive, as
Exodus does. Regex from the signatures is not used.
"""

import json
import os

DATA_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "exodus-trackers.json"
)

_CACHE = None


def load_trackers(path=DATA_PATH):
    """Load the tracker list from JSON, cached in memory after the first call."""
    global _CACHE
    if path == DATA_PATH and _CACHE is not None:
        return _CACHE
    with open(path, "r", encoding="utf-8") as handle:
        trackers = json.load(handle)
    for tracker in trackers:
        tracker["_pieces"] = [
            piece for piece in tracker.get("code", "").split("|") if piece
        ]
    if path == DATA_PATH:
        _CACHE = trackers
    return trackers


def match_trackers(lines, trackers=None):
    """Return trackers whose code signature pieces appear in the text lines.

    lines: list of text lines or blobs (strings).
    Each result is a dict with name, cats, code, net and the matched pieces.
    """
    if trackers is None:
        trackers = load_trackers()
    text = "\n".join(line for line in lines if line)
    if not text:
        return []
    found = []
    for tracker in trackers:
        hits = [piece for piece in tracker["_pieces"] if piece in text]
        if hits:
            found.append(
                {
                    "name": tracker.get("name", ""),
                    "cats": list(tracker.get("cats", [])),
                    "code": tracker.get("code", ""),
                    "net": tracker.get("net", ""),
                    "matched": hits,
                }
            )
    return found


def format_tracker(tracker):
    """Format a tracker result as 'Name, Cat1, Cat2' for scanner output."""
    name = tracker.get("name", "")
    cats = tracker.get("cats", [])
    return ", ".join([name] + list(cats)) if cats else name


if __name__ == "__main__":
    import sys

    text_lines = sys.stdin.read().splitlines()
    for item in match_trackers(text_lines):
        print(format_tracker(item))

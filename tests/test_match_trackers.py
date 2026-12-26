"""Tests for the Exodus tracker matcher.

Tracker data from Exodus Privacy (exodus-privacy.eu.org), gathered by Exodus.
"""

import os
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from trackers.match_trackers import (  # noqa: E402
    DATA_PATH,
    format_tracker,
    load_trackers,
    match_trackers,
)


class TrackerMatcherTest(unittest.TestCase):
    def test_finds_exactly_three_known_trackers(self):
        blob = [
            "classes.dex",
            "com.facebook.ads.AdView",
            "com.adjust.sdk.Adjust",
            "com.appsflyer.AppsFlyerLib",
            "assets/config.json",
            "this text has no tracker signature",
        ]
        found = match_trackers(blob)
        names = sorted(item["name"] for item in found)
        self.assertEqual(names, ["Adjust", "AppsFlyer", "Facebook Ads"])
        by_name = {item["name"]: item for item in found}
        self.assertEqual(by_name["Facebook Ads"]["cats"], ["Advertisement"])
        self.assertEqual(by_name["Adjust"]["cats"], ["Analytics"])
        self.assertEqual(by_name["AppsFlyer"]["cats"], ["Analytics"])
        self.assertEqual(
            format_tracker(by_name["Adjust"]), "Adjust, Analytics"
        )

    def test_matching_is_case_sensitive(self):
        blob = ["COM.FACEBOOK.ADS.ADVIEW"]
        self.assertEqual(match_trackers(blob), [])

    def test_data_file_is_small_and_loads_fast(self):
        size = os.path.getsize(DATA_PATH)
        self.assertLess(size, 200 * 1024)
        start = time.perf_counter()
        trackers = load_trackers()
        elapsed = time.perf_counter() - start
        self.assertEqual(len(trackers), 428)
        self.assertLess(elapsed, 0.5, "tracker file took %.3fs to load" % elapsed)


if __name__ == "__main__":
    unittest.main()

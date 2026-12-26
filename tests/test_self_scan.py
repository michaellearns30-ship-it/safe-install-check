"""Tests for self-scan mode (scanning the scanner repo itself).

Self-scan mode skips the scanner's own files and reports the missing
AndroidManifest.xml as not applicable. Other repos keep the normal rules.
"""

import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from safe_install_check import SafeInstallCheck  # noqa: E402


def make_scanner_repo(tmp, with_markers=True):
    files = {
        "safe_install_check.py": "# regex http://[^\\s] and ws:// text\n",
        "safe_apk.py": "# scanner helper\n",
        "update_exodus_trackers.py": "# update\n",
        "README.md": "example http://example.com/plain link\n",
        "tests/test_url_scan.py": "u = 'http://real.example.com/plain'\n",
        "trackers/__init__.py": "",
        "trackers/exodus-trackers.json": "[]\n",
    }
    if not with_markers:
        files.pop("trackers/exodus-trackers.json")
    for rel, text in files.items():
        path = os.path.join(tmp, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)


class SelfScanTest(unittest.TestCase):
    def test_scanner_repo_skips_own_files_and_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_scanner_repo(tmp)
            checker = SafeInstallCheck(tmp)
            checker.check_repo()
            fails = [f for f in checker.findings if f[0] == "FAIL"]
            self.assertEqual(fails, [])
            manifest = [f for f in checker.findings if f[1] == "AndroidManifest.xml"]
            self.assertEqual(len(manifest), 1)
            self.assertEqual(manifest[0][0], "NOT APPLICABLE")
            own = [
                f for f in checker.findings
                if f[3] and any(
                    part in f[3].replace("\\", "/")
                    for part in (
                        "safe_install_check.py", "safe_apk.py",
                        "update_exodus_trackers.py", "tests/", "README.md",
                        "trackers/exodus-trackers.json",
                    )
                )
            ]
            self.assertEqual(own, [])

    def test_normal_repo_keeps_manifest_and_cleartext_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_scanner_repo(tmp, with_markers=False)
            checker = SafeInstallCheck(tmp)
            checker.check_repo()
            fails = [f for f in checker.findings if f[0] == "FAIL"]
            checks = sorted(f[1] for f in fails)
            self.assertIn("AndroidManifest.xml", checks)
            self.assertIn("Cleartext HTTP URL", checks)
            self.assertIn("Cleartext WebSocket", checks)
            self.assertFalse(
                any(f[0] == "NOT APPLICABLE" for f in checker.findings)
            )

    def test_apk_mode_has_no_self_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = os.path.join(tmp, "t.apk")
            with open(apk, "wb") as f:
                f.write(b"not a zip")
            checker = SafeInstallCheck(apk)
            checker.check_apk()
            self.assertFalse(checker.self_scan)
            self.assertTrue(
                any(f[0] == "FAIL" and f[1] == "APK format"
                    for f in checker.findings)
            )


if __name__ == "__main__":
    unittest.main()

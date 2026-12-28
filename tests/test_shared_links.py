"""Tests for the shared-link check (links and pages that share content).

A share link with a revocable token passes. A fixed public share page with
no off switch is flagged. Token values are masked. Plain public pages are
not flagged.
"""

import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from safe_install_check import SafeInstallCheck  # noqa: E402


def make_repo(tmp, files):
    for rel, text in files.items():
        path = os.path.join(tmp, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)


def share_findings(checker):
    return [f for f in checker.findings if f[1].startswith("Share")]


class SharedLinkCheckTest(unittest.TestCase):
    def test_revocable_token_link_passes_and_token_is_masked(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_repo(tmp, {
                "index.html": '<a href="https://example.com/share/abc?token=SUPERSECRETVALUE1234">open</a>\n',
            })
            checker = SafeInstallCheck(tmp)
            checker.check_shared_links(checker.target)
            found = share_findings(checker)
            self.assertEqual(len(found), 1)
            status, check, reason, _, line = found[0]
            self.assertEqual(status, "PASS")
            self.assertEqual(check, "Shared link: off switch")
            self.assertIn("****1234", reason)
            self.assertNotIn("SUPERSECRETVALUE1234", reason)
            self.assertEqual(line, 1)

    def test_fixed_public_share_page_without_off_switch_is_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_repo(tmp, {
                "share.html": (
                    "<h1>Anyone with the link can view</h1>\n"
                    '<a href="https://example.com/share/public-doc">open</a>\n'
                ),
            })
            checker = SafeInstallCheck(tmp)
            checker.check_shared_links(checker.target)
            found = share_findings(checker)
            statuses = sorted(f[0] for f in found)
            self.assertEqual(statuses, ["FAIL", "WARN"])
            for f in found:
                self.assertIn(
                    "This link stays open after the owner turns it off; add a token or an expiry",
                    f[2],
                )
            link_fail = [f for f in found if f[0] == "FAIL"][0]
            self.assertEqual(link_fail[1], "Shared link without off switch")
            self.assertEqual(link_fail[4], 2)

    def test_link_with_expiry_or_revoke_control_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_repo(tmp, {
                "share.js": (
                    'const a = "https://example.com/room/42?expires=1700000000";\n'
                    '// owner can revoke this link from settings\n'
                    'const b = "https://example.com/invite/join-42";\n'
                ),
            })
            checker = SafeInstallCheck(tmp)
            checker.check_shared_links(checker.target)
            found = share_findings(checker)
            self.assertEqual([f[0] for f in found], ["PASS", "PASS"])
            self.assertEqual(found[1][4], 3)

    def test_plain_public_pages_are_not_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_repo(tmp, {
                "privacy.html": (
                    "<p>This app does not collect personal data.</p>\n"
                    '<a href="https://example.com/privacy">Privacy</a>\n'
                    '<a href="https://example.com/docs/view">Docs</a>\n'
                ),
                "index.html": (
                    '<a href="/preview?page=home">Preview</a>\n'
                    '<a href="https://example.com/home">Home</a>\n'
                ),
            })
            checker = SafeInstallCheck(tmp)
            checker.check_shared_links(checker.target)
            found = share_findings(checker)
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0][0], "PASS")
            self.assertEqual(found[0][1], "Shared links")


if __name__ == "__main__":
    unittest.main()

"""Tests for the cleartext URL scan skip rules.

Binary XML and compiled res/*.xml must not be flagged for the Android
namespace URL. Real text assets with http:// must still be flagged.
"""

import os
import sys
import tempfile
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from safe_install_check import SafeInstallCheck  # noqa: E402

NS = b"http://schemas.android.com/apk/res/android"
NS_AUTO = b"http://schemas.android.com/apk/res-auto"


def http_findings(checker):
    return [
        f for f in checker.findings
        if f[0] == "FAIL" and f[1] == "Cleartext HTTP URL"
    ]


class CleartextUrlSkipTest(unittest.TestCase):
    def test_apk_binary_res_xml_skipped_but_text_asset_flagged(self):
        binary_xml = b"\x03\x00\x08\x00" + b"\xff\x00" + NS + b"\x00\x04\x04path"
        not_utf8_res = b"\xff\xfe\x00\x80" + NS_AUTO
        plain_xml = (
            b'<?xml version="1.0"?><root xmlns:android="' + NS + b'" '
            b'xmlns:app="' + NS_AUTO + b'" '
            b'xmlns:tools="http://schemas.android.com/tools">'
            b'<a href="http://real.example.com/plain"/></root>'
        )
        text_asset = b'var api = "http://real.example.com/js";\n'

        with tempfile.TemporaryDirectory() as tmp:
            apk = os.path.join(tmp, "t.apk")
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr("res/layout/main.xml", binary_xml)
                z.writestr("res/xml/broken.xml", not_utf8_res)
                z.writestr("res/xml/plain.xml", plain_xml)
                z.writestr("assets/app.js", text_asset)

            checker = SafeInstallCheck(apk)
            checker.scan_apk_contents(apk)
            urls = [f[2] for f in http_findings(checker)]
            self.assertEqual(
                sorted(urls),
                [
                    "Found http:// URL: http://real.example.com/js",
                    "Found http:// URL: http://real.example.com/plain",
                ],
            )

    def test_repo_binary_res_xml_skipped_but_text_flagged(self):
        binary_xml = b"\x03\x00\x08\x00" + b"\xff\x00" + NS
        text_asset = "fetch('http://real.example.com/api')\n"
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "app", "src", "main", "res", "layout"))
            with open(os.path.join(tmp, "app", "src", "main", "res", "layout", "m.xml"), "wb") as f:
                f.write(binary_xml)
            with open(os.path.join(tmp, "assets.js"), "w", encoding="utf-8") as f:
                f.write(text_asset)

            checker = SafeInstallCheck(tmp)
            checker.scan_repo_files(checker.target)
            urls = [f[2] for f in http_findings(checker)]
            self.assertEqual(
                urls, ["Found http:// URL: http://real.example.com/api"]
            )


if __name__ == "__main__":
    unittest.main()

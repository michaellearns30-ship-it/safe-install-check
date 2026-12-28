#!/usr/bin/env python3
"""
Safe Install Check - static APK / repo security and compliance scanner.
Purpose: scan an APK or repo folder before sharing or uploading to Google Play.
Limits: static analysis only. Cannot verify real runtime behavior.
"""

import os
import re
import sys
import zipfile
import subprocess
from pathlib import Path
from collections import defaultdict

import safe_apk
import shared_links

# Exodus Privacy tracker matcher. Tracker data from Exodus Privacy
# (exodus-privacy.eu.org), gathered by Exodus.
try:
    from trackers.match_trackers import format_tracker, load_trackers, match_trackers
except Exception:
    format_tracker = load_trackers = match_trackers = None

# ---------- Configuration ----------
DANGEROUS_PERMISSIONS = {
    "ACCESS_FINE_LOCATION": "Precise location",
    "ACCESS_COARSE_LOCATION": "Approximate location",
    "ACCESS_BACKGROUND_LOCATION": "Background location",
    "CAMERA": "Camera",
    "RECORD_AUDIO": "Microphone",
    "READ_CONTACTS": "Read contacts",
    "WRITE_CONTACTS": "Write contacts",
    "READ_SMS": "Read SMS",
    "SEND_SMS": "Send SMS",
    "RECEIVE_SMS": "Receive SMS",
    "READ_CALL_LOG": "Read call log",
    "WRITE_CALL_LOG": "Write call log",
    "READ_EXTERNAL_STORAGE": "Read external storage",
    "WRITE_EXTERNAL_STORAGE": "Write external storage",
    "MANAGE_EXTERNAL_STORAGE": "All files access",
    "QUERY_ALL_PACKAGES": "Query all installed apps",
    "REQUEST_INSTALL_PACKAGES": "Install unknown apps",
    "ACCESS_WIFI_STATE": "Wi-Fi state",
    "ACCESS_NETWORK_STATE": "Network state",
    "BLUETOOTH": "Bluetooth",
    "BLUETOOTH_SCAN": "Bluetooth scan",
    "BLUETOOTH_CONNECT": "Bluetooth connect",
    "SCHEDULE_EXACT_ALARM": "Exact alarm",
    "USE_EXACT_ALARM": "Exact alarm",
    "FOREGROUND_SERVICE": "Foreground service",
    "FOREGROUND_SERVICE_LOCATION": "Foreground location service",
    "FOREGROUND_SERVICE_CAMERA": "Foreground camera service",
    "FOREGROUND_SERVICE_MICROPHONE": "Foreground microphone service",
    "SYSTEM_ALERT_WINDOW": "Overlay window",
    "BIND_ACCESSIBILITY_SERVICE": "Accessibility service",
    "READ_PHONE_STATE": "Read phone state",
}

# Permissions that need a Play declaration / review form
DECLARATION_PERMISSIONS = {
    "QUERY_ALL_PACKAGES": "Needs Play permission declaration form",
    "MANAGE_EXTERNAL_STORAGE": "Needs Play all-files access declaration",
    "ACCESS_BACKGROUND_LOCATION": "Needs Play background location declaration",
    "ACCESS_FINE_LOCATION": "May need Play location declaration (Android 17+)",
    "READ_CONTACTS": "May need Play contacts declaration (Android 17+)",
    "READ_SMS": "Needs Play SMS permission declaration",
    "RECEIVE_SMS": "Needs Play SMS permission declaration",
    "SEND_SMS": "Needs Play SMS permission declaration",
    "READ_CALL_LOG": "Needs Play call log declaration",
    "WRITE_CALL_LOG": "Needs Play call log declaration",
    "BIND_ACCESSIBILITY_SERVICE": "Needs Play accessibility declaration + demo video",
}

# Known tracker / ad SDK keywords (lowercase)
TRACKER_KEYWORDS = [
    "com.google.android.gms.ads", "admob", "doubleclick",
    "com.google.firebase.analytics", "firebase-analytics",
    "com.google.firebase.crashlytics", "crashlytics",
    "com.facebook.ads", "com.facebook.appevents", "facebook-sdk",
    "appsflyer", "adjust", "unityads", "onesignal",
    "sentry", "mixpanel", "amplitude", "segment", "tapjoy", "start.io",
    "com.google.android.gms.measurement",
]

# Famous package names (for impersonation detection)
FAMOUS_PACKAGES = [
    "com.whatsapp", "com.facebook.katana", "com.instagram.android",
    "com.google.android.gm", "com.android.chrome", "com.spotify.music",
    "com.netflix.mediaclient", "com.snapchat.android", "com.twitter.android",
]

# Secret / token patterns (report location only, never the value)
SECRET_PATTERNS = [
    (r'(?i)(api[_-]?key|apikey)\s*[=:]\s*["\']?([A-Za-z0-9_\-]{16,})', "API Key"),
    (r'(?i)(secret|token|password|passwd|pwd)\s*[=:]\s*["\']?([A-Za-z0-9_\-]{12,})', "Secret/Token"),
    (r'(?i)-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----', "Private Key"),
    (r'(?i)(aws_access_key_id|aws_secret_access_key)\s*[=:]\s*["\']?([A-Z0-9]{16,})', "AWS Key"),
    (r'(?i)ghp_[A-Za-z0-9]{36}', "GitHub Token"),
    (r'(?i)AKIA[0-9A-Z]{16}', "AWS Access Key"),
]

# Weak crypto
WEAK_CRYPTO_PATTERNS = [
    (r'AES/ECB', "AES ECB mode"),
    (r'DES/', "DES encryption"),
    (r'MD5', "MD5 hash"),
    (r'SHA1|SHA-1', "SHA1 hash"),
    (r'StaticIV|static_iv|IV\s*=\s*new byte\[\]', "Static IV"),
]

# Android binary XML magic and namespace URLs that are never cleartext links
BINARY_XML_MAGIC = b"\x03\x00\x08\x00"
ANDROID_NAMESPACE_URLS = (
    "http://schemas.android.com/apk/res/android",
    "http://schemas.android.com/apk/res-auto",
    "http://schemas.android.com/tools",
)

# Self-scan mode: when the scan target is this scanner repo, skip the scanner's
# own files and the Android manifest check. Other repos and APKs are unchanged.
SELF_SCAN_MARKERS = ("safe_install_check.py", "trackers/exodus-trackers.json")
SELF_SCAN_SKIP_FILES = {
    "safe_install_check.py",
    "safe_apk.py",
    "update_exodus_trackers.py",
    "README.md",
    "shared_links.py",
    "trackers/exodus-trackers.json",
}
SELF_SCAN_SKIP_DIRS = {"tests"}


class SafeInstallCheck:
    def __init__(self, target_path):
        self.target = Path(target_path)
        self.is_apk = self.target.suffix.lower() == ".apk"
        self.is_dir = self.target.is_dir()
        self.findings = []  # (status, check_name, reason, file, line)
        self.fixes = []     # (priority, file, change)
        self.risk_score = 0
        self.secrets_found = []  # (label, file, line, masked_value)
        self.trackers_seen = set()
        self.tracker_keywords_seen = set()
        self._manifest = None
        self._manifest_err = None
        self.self_scan = False
        self._exodus_text = ""
        if load_trackers is not None:
            try:
                self._exodus_text = "\n".join(
                    (t.get("name", "") + " " + t.get("code", "") + " " + t.get("net", "")).lower()
                    for t in load_trackers()
                )
            except Exception:
                self._exodus_text = ""

    def add(self, status, check, reason, file="", line=""):
        self.findings.append((status, check, reason, file, line))
        if status == "FAIL":
            self.risk_score += 15
        elif status == "WARN":
            self.risk_score += 5
        self.risk_score = min(100, self.risk_score)

    def add_fix(self, priority, file, change):
        self.fixes.append((priority, file, change))

    # ---------- Helpers ----------
    def read_text(self, path):
        try:
            return Path(path).read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return ""

    def mask_secret(self, value):
        if len(value) <= 4:
            return "****"
        return "****" + value[-4:]

    def run_cmd(self, cmd):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            return r.stdout + r.stderr
        except FileNotFoundError:
            return None
        except Exception as e:
            return f"__ERROR__{e}"

    def builtin_manifest(self):
        """Parse AndroidManifest.xml with the built-in parser, once."""
        if self._manifest is None and self._manifest_err is None:
            try:
                self._manifest = safe_apk.read_manifest(str(self.target))
            except Exception as e:
                self._manifest_err = str(e)
        return self._manifest, self._manifest_err

    # ---------- APK mode ----------
    def check_apk(self):
        apk = self.target
        if not zipfile.is_zipfile(apk):
            self.add("FAIL", "APK format", "File is not a valid ZIP/APK", str(apk))
            return

        # 1. Signing (requires apksigner)
        out = self.run_cmd(["apksigner", "verify", "--verbose", "--print-certs", str(apk)])
        if out is None:
            try:
                sig = safe_apk.parse_signing(str(apk))
            except Exception as e:
                self.add("NOT CHECKED", "APK signing", f"apksigner not installed; built-in signing parser failed: {e}", str(apk))
            else:
                note = " (built-in parser)"
                if sig["v2"]:
                    self.add("PASS", "APK signature v2", "v2 signature scheme enabled" + note, str(apk))
                else:
                    self.add("FAIL", "APK signature v2", "No v2 signature detected, APK can be tampered with" + note, str(apk))
                    self.add_fix(1, "build.gradle", "Ensure signingConfig uses v2 signing (enabled by default); check you are not using an old apksigner")
                if sig["v3"]:
                    self.add("PASS", "APK signature v3", "v3 signature scheme enabled" + note, str(apk))
                else:
                    self.add("WARN", "APK signature v3", "No v3 signature detected, consider enabling" + note, str(apk))
                if sig.get("v1") and not sig["v2"] and not sig["v3"]:
                    self.add("WARN", "APK signature v1", "Only v1 (JAR) signature found; v2/v3 not present" + note, str(apk))
                    self.add_fix(1, "build.gradle", "Enable v2/v3 signing in signingConfig")
                if sig.get("cert_sha256"):
                    self.add("PASS", "Certificate SHA-256", f"SHA-256: {sig['cert_sha256']}" + note, str(apk))
                else:
                    self.add("NOT CHECKED", "Certificate SHA-256", "Built-in parser found no signer certificate" + note, str(apk))
                if sig.get("debug_signed"):
                    self.add("FAIL", "Debug signing", "APK is signed with the Android Debug cert and cannot be released" + note, str(apk))
                    self.add_fix(1, "build.gradle", "Release build must use a release signingConfig, not the debug keystore")
                else:
                    self.add("PASS", "Debug signing", "Not signed with the Android Debug certificate" + note, str(apk))
        elif "__ERROR__" in out:
            self.add("NOT CHECKED", "APK signing", f"apksigner failed: {out}", str(apk))
        else:
            if "Verified using v2 scheme" in out and "true" in out:
                self.add("PASS", "APK signature v2", "v2 signature scheme enabled", str(apk))
            else:
                self.add("FAIL", "APK signature v2", "No v2 signature detected, APK can be tampered with", str(apk))
                self.add_fix(1, "build.gradle", "Ensure signingConfig uses v2 signing (enabled by default); check you are not using an old apksigner")
            if "Verified using v3 scheme" in out and "true" in out:
                self.add("PASS", "APK signature v3", "v3 signature scheme enabled", str(apk))
            else:
                self.add("WARN", "APK signature v3", "No v3 signature detected, consider enabling", str(apk))
            m = re.search(r'certificate SHA-256 digest: ([a-f0-9]+)', out)
            if m:
                self.add("PASS", "Certificate SHA-256", f"SHA-256: {m.group(1)}", str(apk))
            if "CN=Android Debug" in out:
                self.add("FAIL", "Debug signing", "APK is signed with the Android Debug cert and cannot be released", str(apk))
                self.add_fix(1, "build.gradle", "Release build must use a release signingConfig, not the debug keystore")
            else:
                self.add("PASS", "Debug signing", "Not signed with the Android Debug certificate", str(apk))

        # 2. Permissions (requires aapt2 or aapt)
        perm_out = self.run_cmd(["aapt2", "dump", "permissions", str(apk)])
        if perm_out is None:
            perm_out = self.run_cmd(["aapt", "dump", "permissions", str(apk)])
        if perm_out is None:
            man, err = self.builtin_manifest()
            if man is None:
                self.add("NOT CHECKED", "Permission list", f"aapt2/aapt not installed; built-in manifest parser failed: {err}", str(apk))
            else:
                perms = list(dict.fromkeys(man.get("permissions", [])))
                if not perms:
                    self.add("PASS", "Permission list", "No permissions declared (built-in parser)", str(apk))
                else:
                    self.add("PASS", "Permission list", f"{len(perms)} permissions: {', '.join(perms)} (built-in parser)", str(apk))
                    for p in perms:
                        short = p.split(".")[-1]
                        if short in DANGEROUS_PERMISSIONS:
                            if short in DECLARATION_PERMISSIONS:
                                self.add("WARN", f"Dangerous permission: {short}",
                                         f"{DANGEROUS_PERMISSIONS[short]} — {DECLARATION_PERMISSIONS[short]} (built-in parser)", str(apk))
                            else:
                                self.add("WARN", f"Dangerous permission: {short}",
                                         f"{DANGEROUS_PERMISSIONS[short]} — confirm the code actually uses it (built-in parser)", str(apk))
        elif "__ERROR__" in perm_out:
            self.add("NOT CHECKED", "Permission list", f"aapt failed: {perm_out}", str(apk))
        else:
            perms = re.findall(r'uses-permission: name=\'([^\']+)\'', perm_out)
            if not perms:
                self.add("PASS", "Permission list", "No permissions declared", str(apk))
            else:
                self.add("PASS", "Permission list", f"{len(perms)} permissions: {', '.join(perms)}", str(apk))
                for p in perms:
                    short = p.split(".")[-1]
                    if short in DANGEROUS_PERMISSIONS:
                        if short in DECLARATION_PERMISSIONS:
                            self.add("WARN", f"Dangerous permission: {short}",
                                     f"{DANGEROUS_PERMISSIONS[short]} — {DECLARATION_PERMISSIONS[short]}", str(apk))
                        else:
                            self.add("WARN", f"Dangerous permission: {short}",
                                     f"{DANGEROUS_PERMISSIONS[short]} — confirm the code actually uses it", str(apk))

        # 3. Manifest checks (requires aapt2 dump xmltree)
        manifest_out = self.run_cmd(["aapt2", "dump", "xmltree", "--file", "AndroidManifest.xml", str(apk)])
        if manifest_out is None:
            man, err = self.builtin_manifest()
            if man is None:
                self.add("NOT CHECKED", "Manifest check", f"aapt2 not installed; built-in manifest parser failed: {err}", str(apk))
            else:
                note = " (built-in parser)"
                if man.get("package"):
                    self.add("PASS", "Package name", f"package={man['package']}" + note, str(apk))
                if man.get("min_sdk") is not None:
                    self.add("PASS", "minSdkVersion", f"minSdk={man['min_sdk']}" + note, str(apk))
                if man.get("debuggable") is True:
                    self.add("FAIL", "android:debuggable", "Manifest has debuggable=true; release builds must be false" + note, str(apk))
                    self.add_fix(1, "AndroidManifest.xml", "Remove android:debuggable=\"true\" or set it to false")
                else:
                    self.add("PASS", "android:debuggable", "debuggable not enabled" + note, str(apk))
                if man.get("allow_backup") is True:
                    self.add("WARN", "android:allowBackup", "allowBackup=true; user data may be extractable via backup" + note, str(apk))
                    self.add_fix(3, "AndroidManifest.xml", "If not needed, set android:allowBackup=\"false\"")
                if man.get("uses_cleartext_traffic") is True:
                    self.add("FAIL", "Cleartext traffic", "usesCleartextTraffic=true allows HTTP plaintext" + note, str(apk))
                    self.add_fix(1, "AndroidManifest.xml", "Set android:usesCleartextTraffic=\"false\" or restrict via networkSecurityConfig")
                exported_count = man.get("exported_count", 0)
                if exported_count:
                    self.add("WARN", "Exported components", f"{exported_count} exported=true components detected; confirm each is necessary and protected" + note, str(apk))
                    self.add_fix(2, "AndroidManifest.xml", "Review every exported=true Activity/Service/Receiver/Provider; set false if unneeded or guard with a permission")
        elif "__ERROR__" in manifest_out:
            self.add("NOT CHECKED", "Manifest check", f"aapt2 failed: {manifest_out}", str(apk))
        else:
            if "debuggable" in manifest_out and "true" in manifest_out:
                self.add("FAIL", "android:debuggable", "Manifest has debuggable=true; release builds must be false", str(apk))
                self.add_fix(1, "AndroidManifest.xml", "Remove android:debuggable=\"true\" or set it to false")
            else:
                self.add("PASS", "android:debuggable", "debuggable not enabled", str(apk))

            if 'allowBackup' in manifest_out and 'true' in manifest_out:
                self.add("WARN", "android:allowBackup", "allowBackup=true; user data may be extractable via backup", str(apk))
                self.add_fix(3, "AndroidManifest.xml", "If not needed, set android:allowBackup=\"false\"")
            if 'usesCleartextTraffic' in manifest_out and 'true' in manifest_out:
                self.add("FAIL", "Cleartext traffic", "usesCleartextTraffic=true allows HTTP plaintext", str(apk))
                self.add_fix(1, "AndroidManifest.xml", "Set android:usesCleartextTraffic=\"false\" or restrict via networkSecurityConfig")
            exported = re.findall(r'exported.*?=.*?\(type 0x12\)0xffffffff', manifest_out)
            if exported:
                self.add("WARN", "Exported components", f"{len(exported)} exported=true components detected; confirm each is necessary and protected", str(apk))
                self.add_fix(2, "AndroidManifest.xml", "Review every exported=true Activity/Service/Receiver/Provider; set false if unneeded or guard with a permission")

        # 4. Scan APK contents (pure zip read)
        self.scan_apk_contents(apk)

        # 5. targetSdk (requires aapt2 dump badging)
        badging = self.run_cmd(["aapt2", "dump", "badging", str(apk)])
        if badging is None:
            badging = self.run_cmd(["aapt", "dump", "badging", str(apk)])
        if badging and "__ERROR__" not in badging:
            m = re.search(r'targetSdkVersion:\'(\d+)\'', badging)
            if m:
                target = int(m.group(1))
                if target >= 36:
                    self.add("PASS", "targetSdkVersion", f"targetSdk={target}, meets the Play requirement after Aug 2026 (API 36)", str(apk))
                elif target >= 35:
                    self.add("WARN", "targetSdkVersion", f"targetSdk={target}; new apps need API 36 after Aug 31, 2026", str(apk))
                    self.add_fix(2, "build.gradle", "Raise targetSdk to 36 (Android 16)")
                else:
                    self.add("FAIL", "targetSdkVersion", f"targetSdk={target}, below the Play minimum", str(apk))
                    self.add_fix(1, "build.gradle", "Raise targetSdk to 36 (Android 16)")
            m2 = re.search(r'versionCode:\'(\d+)\'', badging)
            if m2:
                self.add("PASS", "versionCode", f"versionCode={m2.group(1)}", str(apk))
            else:
                self.add("WARN", "versionCode", "No versionCode detected", str(apk))
            m3 = re.search(r'versionName:\'([^\']+)\'', badging)
            if m3:
                self.add("PASS", "versionName", f"versionName={m3.group(1)}", str(apk))
            else:
                self.add("WARN", "versionName", "No versionName detected", str(apk))
        else:
            man, err = self.builtin_manifest()
            if man is None:
                self.add("NOT CHECKED", "targetSdkVersion", f"aapt/aapt2 not installed; built-in manifest parser failed: {err}", str(apk))
            else:
                note = " (built-in parser)"
                target = man.get("target_sdk")
                if isinstance(target, int):
                    if target >= 36:
                        self.add("PASS", "targetSdkVersion", f"targetSdk={target}, meets the Play requirement after Aug 2026 (API 36)" + note, str(apk))
                    elif target >= 35:
                        self.add("WARN", "targetSdkVersion", f"targetSdk={target}; new apps need API 36 after Aug 31, 2026" + note, str(apk))
                        self.add_fix(2, "build.gradle", "Raise targetSdk to 36 (Android 16)")
                    else:
                        self.add("FAIL", "targetSdkVersion", f"targetSdk={target}, below the Play minimum" + note, str(apk))
                        self.add_fix(1, "build.gradle", "Raise targetSdk to 36 (Android 16)")
                elif target is not None:
                    self.add("WARN", "targetSdkVersion", f"targetSdk={target} (preview codename)" + note, str(apk))
                else:
                    self.add("NOT CHECKED", "targetSdkVersion", "Built-in parser found no targetSdkVersion" + note, str(apk))
                vc = man.get("version_code")
                if vc is not None:
                    self.add("PASS", "versionCode", f"versionCode={vc}" + note, str(apk))
                else:
                    self.add("WARN", "versionCode", "No versionCode detected" + note, str(apk))
                vn = man.get("version_name")
                if vn is not None:
                    self.add("PASS", "versionName", f"versionName={vn}" + note, str(apk))
                else:
                    self.add("WARN", "versionName", "No versionName detected" + note, str(apk))

    def scan_apk_contents(self, apk):
        """Scan all readable text files inside the APK for secrets, URLs, SDKs."""
        try:
            with zipfile.ZipFile(apk, 'r') as z:
                names = z.namelist()
                so_files = [n for n in names if n.endswith(".so")]
                if so_files:
                    self.add("WARN", "Native libraries", f"{len(so_files)} .so files: {', '.join(so_files[:5])}", str(apk))
                    self.add_fix(3, "build.gradle", "Confirm every native library is trusted; remove unused ABIs if possible")

                text_exts = ('.xml', '.json', '.txt', '.properties', '.js', '.html', '.htm', '.css', '.yml', '.yaml')
                for name in names:
                    if name.endswith(text_exts) and z.getinfo(name).file_size < 2_000_000:
                        try:
                            raw = z.read(name)
                        except Exception:
                            continue
                        content = raw.decode('utf-8', errors='ignore')
                        self.scan_text_for_secrets(content, f"{apk}!/{name}", 0)
                        if not self.skip_url_scan(raw, name):
                            self.scan_text_for_urls(content, f"{apk}!/{name}")
                        self.scan_text_for_trackers(content, f"{apk}!/{name}")

                # Scan dex files for tracker code signatures (binary-safe).
                for name in names:
                    if name.endswith(".dex"):
                        if z.getinfo(name).file_size > 20_000_000:
                            self.add("NOT CHECKED", "Dex tracker scan",
                                     f"{name} is larger than 20 MB, skipped tracker scan",
                                     f"{apk}!/{name}")
                            continue
                        try:
                            raw = z.read(name)
                        except Exception:
                            continue
                        dex_text = raw.decode("utf-8", errors="ignore")
                        self.scan_dex_for_trackers(dex_text, f"{apk}!/{name}")
                        self.scan_text_for_urls(dex_text, f"{apk}!/{name}")
        except Exception as e:
            self.add("WARN", "APK content scan", f"Error reading APK contents: {e}", str(apk))

    def scan_text_for_secrets(self, content, file, base_line):
        for pattern, label in SECRET_PATTERNS:
            for m in re.finditer(pattern, content):
                line = base_line + content[:m.start()].count('\n') + 1
                value = m.group(2) if m.lastindex and m.lastindex >= 2 else m.group(0)
                masked = self.mask_secret(value)
                self.secrets_found.append((label, file, line, masked))
                self.add("FAIL", f"Suspected secret: {label}",
                         f"Line {line} of {file} looks like a {label} (masked: {masked})", file, line)
                self.add_fix(1, file, f"Line {line} looks like a {label}; remove it and rotate the key")

    def skip_url_scan(self, raw, path):
        """True for binary XML and compiled res/*.xml that is not plain text."""
        if raw[:4] == BINARY_XML_MAGIC:
            return True
        norm = path.replace("\\", "/").lower()
        if norm.endswith(".xml"):
            parts = norm.split("/")
            if "res" in parts:
                try:
                    raw.decode("utf-8")
                except UnicodeDecodeError:
                    return True
        return False

    def scan_text_for_urls(self, content, file):
        urls = re.findall(r'https?://[^\s"\'<>\x00-\x1f\x7f]+', content)
        for u in set(urls):
            if any(u == ns or u.startswith(ns) for ns in ANDROID_NAMESPACE_URLS):
                continue
            if u.startswith("http://"):
                self.add("FAIL", "Cleartext HTTP URL", f"Found http:// URL: {u}", file)
                self.add_fix(1, file, f"Change {u} to https://")
        if "ws://" in content:
            self.add("FAIL", "Cleartext WebSocket", "Found ws:// plaintext WebSocket", file)
            self.add_fix(1, file, "Change ws:// to wss://")

    def _add_tracker_finding(self, item, file):
        name = item.get("name", "")
        if not name or name in self.trackers_seen:
            return
        self.trackers_seen.add(name)
        cats = ", ".join(item.get("cats", []))
        check = f"Tracker: {name} ({cats})" if cats else f"Tracker: {name}"
        label = format_tracker(item) if format_tracker else name
        self.add("WARN", check,
                 f"{label} code signature matched in {file}; confirm it is intentional", file)
        self.add_fix(3, file, f"Confirm whether {name} is really needed; remove the dependency if not")

    def scan_dex_for_trackers(self, content, file):
        """Match tracker code signatures in decoded dex text, plain and dotted."""
        if match_trackers is None:
            return
        for text in (content, content.replace("/", ".")):
            try:
                found = match_trackers([text])
            except Exception:
                found = []
            for item in found:
                self._add_tracker_finding(item, file)

    def scan_text_for_trackers(self, content, file):
        if match_trackers is not None:
            try:
                found = match_trackers([content])
            except Exception:
                found = []
            for item in found:
                self._add_tracker_finding(item, file)

        # Old keyword list is a fallback only for names the Exodus list does not cover.
        low = content.lower()
        for kw in TRACKER_KEYWORDS:
            if kw in low and kw not in self._exodus_text and kw not in self.tracker_keywords_seen:
                self.tracker_keywords_seen.add(kw)
                self.add("WARN", f"Tracker/SDK keyword found: {kw}",
                         f"'{kw}' appears in {file}; confirm it is intentional", file)
                self.add_fix(3, file, f"Confirm whether {kw} is really needed; remove the dependency if not")

    # ---------- Repo mode ----------
    def is_scanner_repo(self, root):
        """True when root is this scanner repo (its marker files are present)."""
        return all((root / rel).is_file() for rel in SELF_SCAN_MARKERS)

    def skip_in_self_scan(self, path, root):
        """True for the scanner's own files, only in self-scan mode."""
        if not self.self_scan:
            return False
        try:
            rel = Path(path).resolve().relative_to(root.resolve()).as_posix()
        except Exception:
            return False
        if rel in SELF_SCAN_SKIP_FILES:
            return True
        return rel.split("/", 1)[0] in SELF_SCAN_SKIP_DIRS

    def check_repo(self):
        root = self.target
        self.self_scan = self.is_scanner_repo(root)

        manifests = list(root.rglob("AndroidManifest.xml"))
        if not manifests:
            if self.self_scan:
                self.add("NOT APPLICABLE", "AndroidManifest.xml",
                         "Not applicable: this is the scanner repo (a Python tool), not an Android app",
                         str(root))
            else:
                self.add("FAIL", "AndroidManifest.xml", "No AndroidManifest.xml found", str(root))
        else:
            for mf in manifests:
                self.check_manifest_file(mf)

        gradles = list(root.rglob("build.gradle")) + list(root.rglob("build.gradle.kts"))
        if not gradles:
            self.add("WARN", "build.gradle", "No build.gradle found", str(root))
        else:
            for g in gradles:
                self.check_gradle_file(g)

        wrapper_props = list(root.rglob("gradle-wrapper.properties"))
        if wrapper_props:
            self.add("PASS", "Gradle Wrapper", "gradle-wrapper.properties exists", str(wrapper_props[0]))
        else:
            self.add("WARN", "Gradle Wrapper", "No gradle-wrapper.properties; builds may not be reproducible", str(root))

        workflows = list(root.rglob(".github/workflows/*.yml")) + list(root.rglob(".github/workflows/*.yaml"))
        if not workflows:
            self.add("WARN", "GitHub Actions", "No GitHub Actions workflow found", str(root))
        else:
            for wf in workflows:
                self.check_workflow_file(wf)

        self.scan_repo_files(root)
        self.check_privacy_policy(root)

        for readme in list(root.rglob("README*")) + list(root.rglob("readme*")):
            self.check_readme(readme)

        self.check_web_files(root)
        self.check_shared_links(root)
        self.check_signing_config(root)
        self.check_minify(root)

    def check_manifest_file(self, mf):
        content = self.read_text(mf)
        lines = content.split('\n')

        for i, line in enumerate(lines, 1):
            if 'android:debuggable' in line and 'true' in line:
                self.add("FAIL", "android:debuggable", "Manifest has debuggable=true", str(mf), i)
                self.add_fix(1, str(mf), f"Line {i}: remove android:debuggable=\"true\"")
            if 'android:allowBackup' in line and 'true' in line:
                self.add("WARN", "android:allowBackup", "allowBackup=true", str(mf), i)
                self.add_fix(3, str(mf), f"Line {i}: set to false if not needed")
            if 'android:usesCleartextTraffic' in line and 'true' in line:
                self.add("FAIL", "Cleartext traffic", "usesCleartextTraffic=true", str(mf), i)
                self.add_fix(1, str(mf), f"Line {i}: set to false or configure networkSecurityConfig")
            if 'exported="true"' in line and 'MAIN' not in line and 'LAUNCHER' not in line:
                self.add("WARN", "Exported component", "exported=true component; confirm it is necessary", str(mf), i)
                self.add_fix(2, str(mf), f"Line {i}: set false if unneeded or guard with android:permission")

        perms = re.findall(r'uses-permission[^>]*android:name="([^"]+)"', content)
        if perms:
            self.add("PASS", "Permission list", f"Manifest declares {len(perms)} permissions: {', '.join(perms)}", str(mf))
            for p in perms:
                short = p.split(".")[-1]
                if short in DANGEROUS_PERMISSIONS:
                    if short in DECLARATION_PERMISSIONS:
                        self.add("WARN", f"Dangerous permission: {short}",
                                 f"{DANGEROUS_PERMISSIONS[short]} — {DECLARATION_PERMISSIONS[short]}", str(mf))
                    else:
                        self.add("WARN", f"Dangerous permission: {short}",
                                 f"{DANGEROUS_PERMISSIONS[short]} — confirm the code actually uses it", str(mf))
        else:
            self.add("PASS", "Permission list", "Manifest declares no permissions", str(mf))

    def check_gradle_file(self, gf):
        content = self.read_text(gf)
        lines = content.split('\n')

        for i, line in enumerate(lines, 1):
            m = re.search(r'targetSdk(?:Version)?\s*[=:]?\s*(\d+)', line)
            if m:
                target = int(m.group(1))
                if target >= 36:
                    self.add("PASS", "targetSdkVersion", f"targetSdk={target}", str(gf), i)
                elif target >= 35:
                    self.add("WARN", "targetSdkVersion", f"targetSdk={target}; needs 36 after Aug 2026", str(gf), i)
                    self.add_fix(2, str(gf), f"Line {i}: raise to 36")
                else:
                    self.add("FAIL", "targetSdkVersion", f"targetSdk={target}, below the Play requirement", str(gf), i)
                    self.add_fix(1, str(gf), f"Line {i}: raise to 36")

        if 'minifyEnabled' in content:
            if 'minifyEnabled true' in content or 'isMinifyEnabled = true' in content:
                self.add("PASS", "Code shrink/obfuscate", "minifyEnabled=true", str(gf))
            else:
                self.add("WARN", "Code shrink/obfuscate", "minifyEnabled is not enabled", str(gf))
                self.add_fix(2, str(gf), "Enable minifyEnabled true and shrinkResources true in release")
        else:
            self.add("WARN", "Code shrink/obfuscate", "No minifyEnabled setting found", str(gf))
            self.add_fix(2, str(gf), "Add minifyEnabled true to the release buildType")

        if 'signingConfigs' in content or 'signingConfig' in content:
            self.add("PASS", "Signing config", "signingConfig present", str(gf))
        else:
            self.add("WARN", "Signing config", "No signingConfig found; likely using debug signing", str(gf))
            self.add_fix(1, str(gf), "Configure a release signingConfig using a release keystore")

    def check_workflow_file(self, wf):
        content = self.read_text(wf)
        lines = content.split('\n')

        if 'gradlew' in content and ('assembleRelease' in content or 'assemble' in content):
            self.add("PASS", "Build gate", "Workflow includes a Gradle build step", str(wf))
        else:
            self.add("WARN", "Build gate", "No Gradle build command found in the workflow", str(wf))

        for i, line in enumerate(lines, 1):
            if 'secrets.' in line:
                self.add("PASS", "Secrets usage", f"Line {i} references GitHub Secrets (values are not shown in logs)", str(wf), i)

        self.scan_text_for_secrets(content, str(wf), 0)
        self.scan_text_for_urls(content, str(wf))

    def scan_repo_files(self, root):
        env_files = list(root.rglob(".env*"))
        if env_files:
            self.add("FAIL", ".env file", f".env file found: {env_files}; do not commit it", str(env_files[0]))
            self.add_fix(1, str(env_files[0]), "Delete the .env file and add it to .gitignore")

        ks_files = list(root.rglob("*.keystore")) + list(root.rglob("*.jks"))
        if ks_files:
            self.add("FAIL", "Signing key file", f"keystore/jks found: {ks_files}; do not commit it", str(ks_files[0]))
            self.add_fix(1, str(ks_files[0]), "Remove the signing key file immediately, rotate the key, add it to .gitignore")

        text_exts = ('.java', '.kt', '.xml', '.json', '.properties', '.gradle', '.kts',
                     '.yml', '.yaml', '.md', '.txt', '.js', '.html', '.css', '.py')
        for f in root.rglob("*"):
            if self.skip_in_self_scan(f, root):
                continue
            if f.is_file() and f.suffix.lower() in text_exts and f.stat().st_size < 2_000_000:
                try:
                    raw = f.read_bytes()
                except Exception:
                    raw = b""
                content = raw.decode("utf-8", errors="ignore")
                self.scan_text_for_secrets(content, str(f), 0)
                if not self.skip_url_scan(raw, str(f)):
                    self.scan_text_for_urls(content, str(f))
                self.scan_text_for_trackers(content, str(f))

                for pattern, label in WEAK_CRYPTO_PATTERNS:
                    if re.search(pattern, content, re.IGNORECASE):
                        self.add("WARN", f"Weak crypto: {label}", f"{label} found in {f}", str(f))
                        self.add_fix(3, str(f), f"Replace {label} with a stronger algorithm")

                if 'DexClassLoader' in content or 'PathClassLoader' in content:
                    self.add("WARN", "Dynamic class loading", f"DexClassLoader/PathClassLoader found in {f}", str(f))
                    self.add_fix(3, str(f), "Confirm the dynamic source is trusted; remove it otherwise")
                if 'Runtime.getRuntime().exec' in content or 'ProcessBuilder' in content:
                    self.add("WARN", "Command execution", f"Runtime.exec/ProcessBuilder found in {f}", str(f))
                    self.add_fix(3, str(f), "Confirm command execution is necessary and arguments are not attacker-controlled")
                if 'addJavascriptInterface' in content:
                    self.add("WARN", "WebView JS bridge", f"addJavascriptInterface found in {f}", str(f))
                    self.add_fix(2, str(f), "Load only trusted content in the WebView and remove unnecessary JS bridges")

    def check_privacy_policy(self, root):
        pp_files = []
        for pattern in ["*privacy*", "*Privacy*", "*PRIVACY*"]:
            pp_files.extend(root.rglob(pattern))
        pp_files = [f for f in pp_files if f.is_file() and f.suffix.lower() in ('.md', '.html', '.htm', '.txt')]
        if pp_files:
            self.add("PASS", "Privacy policy file", f"Found privacy policy: {pp_files[0]}", str(pp_files[0]))
            content = self.read_text(pp_files[0])
            if len(content) < 100:
                self.add("WARN", "Privacy policy content", "Privacy policy is very short and may be incomplete", str(pp_files[0]))
        else:
            self.add("WARN", "Privacy policy file", "No privacy policy file found (*privacy*)", str(root))
            self.add_fix(3, str(root), "Add PRIVACY.md or privacy.html and make sure the URL in Play Console is reachable")

    def check_readme(self, readme):
        content = self.read_text(readme)
        self.scan_text_for_secrets(content, str(readme), 0)
        if 'ghp_' in content or 'AKIA' in content:
            self.add("FAIL", "README secret", "README appears to contain a key/token", str(readme))
            self.add_fix(1, str(readme), "Remove the secret from the README immediately and rotate it")

    def check_web_files(self, root):
        html_files = list(root.rglob("*.html")) + list(root.rglob("*.htm"))
        for hf in html_files:
            content = self.read_text(hf)
            for m in re.finditer(r'http://[^\s"\'<>]+', content):
                self.add("FAIL", "Web cleartext link", f"HTML contains http:// link: {m.group(0)}", str(hf))
                self.add_fix(1, str(hf), "Change http:// to https://")
            scripts = re.findall(r'<script[^>]+src="([^"]+)"', content)
            for s in scripts:
                if not s.startswith("https://"):
                    self.add("WARN", "Third-party script", f"Script is not HTTPS or is third-party: {s}", str(hf))
            if 'console.log' in content and ('key' in content.lower() or 'token' in content.lower()):
                self.add("WARN", "Console logging", "console.log in HTML/JS may leak sensitive info", str(hf))

    def check_shared_links(self, root):
        shared_links.check_shared_links(self, root)

    def check_signing_config(self, root):
        gradles = list(root.rglob("build.gradle")) + list(root.rglob("build.gradle.kts"))
        for g in gradles:
            content = self.read_text(g)
            if 'storeFile' in content or 'storePassword' in content:
                if re.search(r'storePassword\s*[=:]\s*["\'][^"\']+["\']', content):
                    if 'System.getenv' not in content and 'project.findProperty' not in content:
                        self.add("FAIL", "Hardcoded signing password", "build.gradle appears to hardcode storePassword", str(g))
                        self.add_fix(1, str(g), "Use env vars or gradle.properties (not committed) for signing passwords")

    def check_minify(self, root):
        gradles = list(root.rglob("build.gradle")) + list(root.rglob("build.gradle.kts"))
        found = False
        for g in gradles:
            content = self.read_text(g)
            if 'minifyEnabled true' in content or 'isMinifyEnabled = true' in content:
                found = True
                break
        if found:
            self.add("PASS", "Release shrink/obfuscate", "minifyEnabled=true detected", str(root))
        else:
            self.add("WARN", "Release shrink/obfuscate", "minifyEnabled=true not detected; release may not be obfuscated", str(root))
            self.add_fix(2, str(root), "In app/build.gradle release buildType set minifyEnabled true and shrinkResources true")

    # ---------- Report ----------
    def report(self):
        print("=" * 72)
        print("Safe Install Check — static security report")
        print(f"Target: {self.target}")
        print(f"Mode: {'APK' if self.is_apk else 'Repo'}")
        print("=" * 72)
        print()

        groups = defaultdict(list)
        for f in self.findings:
            groups[f[0]].append(f)

        for status in ["FAIL", "WARN", "PASS", "NOT CHECKED", "NOT APPLICABLE"]:
            items = groups.get(status, [])
            if not items:
                continue
            print(f"--- {status} ({len(items)}) ---")
            for _, check, reason, file, line in items:
                loc = f" [{file}" + (f":{line}" if line else "") + "]" if file else ""
                print(f"  [{status}] {check}: {reason}{loc}")
            print()

        if self.secrets_found:
            print("--- Suspected secrets/tokens (masked) ---")
            for label, file, line, masked in self.secrets_found:
                print(f"  {label}: {masked} @ {file}:{line}")
            print()

        print("=" * 72)
        print(f"Risk score: {self.risk_score}/100")
        if self.risk_score == 0:
            print("Verdict: ready to share (static checks found nothing)")
        elif self.risk_score <= 30:
            print("Verdict: ready to share (but WARNs exist; review them)")
        else:
            print("Verdict: NOT READY (FAIL or high risk present)")
        print("=" * 72)

        if self.fixes:
            print()
            print("--- Fix list (most serious first) ---")
            seen = set()
            for prio, file, change in sorted(self.fixes, key=lambda x: x[0]):
                key = (file, change)
                if key in seen:
                    continue
                seen.add(key)
                level = {1: "Now", 2: "Soon", 3: "Suggested"}.get(prio, "Suggested")
                print(f"  [{level}] {file}: {change}")

        print()
        print("Note: this is static analysis only. Real behavior, the Play Console Data Safety form, content rating,")
        print("and privacy policy accuracy must still be checked by hand.")
        print("Even if every check passes, Play can still reject the app for manual-review reasons, policy changes, or runtime behavior.")
        print()
        print("Manual step - Shared link test: open the shared link. Then turn it off from the owner side")
        print("(remove the share or the token). Open the same link again. It must stop working.")
        print("If it still opens, the link is not protected.")

        return 1 if any(f[0] == "FAIL" for f in self.findings) else 0


def main():
    if len(sys.argv) < 2:
        print("Usage: python3 safe_install_check.py <APK file or repo directory>")
        sys.exit(2)

    target = sys.argv[1]
    checker = SafeInstallCheck(target)

    if checker.is_apk:
        checker.check_apk()
    elif checker.is_dir:
        checker.check_repo()
    else:
        print(f"Error: {target} is neither an APK file nor a directory")
        sys.exit(2)

    exit_code = checker.report()
    sys.exit(exit_code)


if __name__ == "__main__":
    main()

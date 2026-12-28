# Safe Install Check

Static scanner for an Android APK or a repo folder. It checks the app before
you share it or upload it to Google Play. Python 3 standard library only.

## What it checks

- Permissions and Play declaration needs
- Trackers from the Exodus Privacy list
- Secrets and tokens, with values masked
- Weak crypto (ECB, DES, MD5, SHA1, static IV)
- `android:debuggable`
- Cleartext traffic (`http://` URLs and cleartext WebSocket)
- Exported components
- `android:allowBackup`
- `targetSdkVersion` against the Play minimum
- Signing schemes v2 and v3 (using `apksigner` if present, else the built-in parser)
- Debug signing certificate
- Native libraries (`.so` files)
- Privacy policy file
- Code shrink/obfuscate (`minifyEnabled`)
- Shared links and share pages: shows if the link has an off switch (token, expiry, or revoke control)

For APKs, the scanner uses `apksigner` and `aapt2`/`aapt` when installed.
When those tools are missing it uses the built-in parsers in `safe_apk.py`.

## Run it on a phone in Termux

```sh
pkg install python
python3 safe_install_check.py app.apk
python3 safe_install_check.py path/to/repo
```

Keep these files together in one folder:

- `safe_install_check.py`
- `safe_apk.py`
- `shared_links.py`
- `trackers/` (the matcher and `exodus-trackers.json`)
- `update_exodus_trackers.py` (optional, to refresh the tracker list)

To refresh the tracker list:

```sh
python3 update_exodus_trackers.py
```

## How to read the report statuses

- **FAIL**: a real problem. The scanner exits 1, and CI fails. Fix it or confirm it is safe.
- **WARN**: check it by hand. The scanner exits 0, and CI does not fail.
- **PASS**: the check ran and found nothing.
- **NOT CHECKED**: the check could not run (for example a tool is missing or a file is larger than the limit). Do not treat it as a pass.

The report ends with a risk score from 0 to 100 and a verdict.

## What it cannot do

- It is static analysis only. It does not run the app.
- It cannot detect runtime malware or hidden behavior.
- It is not Play Protect and does not replace the Play Console Data Safety form.
- A clean report does not guarantee Play approval. Reviewers can still reject an app.
- It cannot open a shared link and turn it off. Do the shared link test by hand: open the shared link, turn it off from the owner side, then open the same link again. It must stop working.

## Credit

Tracker data is from Exodus Privacy (exodus-privacy.eu.org), gathered by Exodus.

## CI example

This repo runs the unit tests only (the `self-test` job), and only when the
workflow is started by hand with `workflow_dispatch`. It does not scan its own
source. App repos call the gate from their own build workflow; `self-test` is
skipped on `workflow_call`.

Add `.github/workflows/safe-install-check.yml` from this repo to the app repo, or
copy the scanner files (`safe_install_check.py`, `safe_apk.py`, `shared_links.py`, `trackers/`) into
the app repo. Another option is to check out this repo into `tools/safe-install-check`
and run the scanner from there.

Caller workflow in the app repo: build the APK, upload it as an artifact, then call
the gate.

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: ./gradlew assembleRelease
      - uses: actions/upload-artifact@v4
        with: { name: app-apk, path: app/build/outputs/apk/release/*.apk }
  gate:
    needs: build
    uses: YOUR-ORG/safe-install-check/.github/workflows/safe-install-check.yml@main
    with:
      artifact_name: app-apk
```

The gate calls `python3 safe_install_check.py` on the downloaded APK and writes the
report to the job summary. A FAIL fails the job. WARN and NOT CHECKED do not.

## How another repo calls this gate

This workflow is reusable (`on: workflow_call`). In a caller repo it checks out the
caller's files into `target-repo/` and the scanner from this repo into `scanner/`,
then runs the scanner on `target-repo/` by default.

```yaml
name: Safe Install Check
on: [push, pull_request]
jobs:
  gate:
    uses: michaellearns30-ship-it/safe-install-check/.github/workflows/safe-install-check.yml@main
    with:
      target: target-repo
```

Because this scanner repo is private, the caller repo needs a secret named
`SCANNER_TOKEN` with read access to `safe-install-check`. Without it the default
`github.token` only reads the caller repo, so the second checkout fails. Once the
scanner repo is public, the plain token (`github.token`) is enough and no secret
is needed.

Pass `artifact_name` instead of `target` to scan an APK artifact built in the
same workflow.

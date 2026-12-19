# AppShield Quick-Start Examples

This guide walks through installing AppShield `0.3.0`, checking your toolchain, generating an offline ECDSA P-256 license, protecting an Android Gradle project, and verifying the resulting APK or AAB.

---

## 1. Install and Verify Environment

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --no-index --find-links .\dist appshield-0.3.0-py3-none-any.whl

appshield --version
appshield info
appshield doctor --project-dir tests/fixtures/sample_android_gradle_project
```

---

## 2. Generate Offline ECDSA P-256 License (Optional System E)

Keep `lic_priv.b64` strictly outside your Android repository and APK. Only `lic_pub.b64` and `appshield_license.json` are referenced by `appshield.yaml`.

```bash
appshield license keygen --private-out lic_priv.b64 --public-out lic_pub.b64
appshield license sign \
  --private-key lic_priv.b64 \
  --public-key lic_pub.b64 \
  --package-name com.appshield.nativefixture \
  --cert-sha256 <64-char-hex-keystore-sha256> \
  --out appshield_license.json
appshield license verify \
  --license appshield_license.json \
  --public-key lic_pub.b64 \
  --package-name com.appshield.nativefixture \
  --cert-sha256 <64-char-hex-keystore-sha256>
```

---

## 3. Example `appshield.yaml`

```yaml
version: "1.0"
project_name: "native_jni_sample"
platform: "android"

input:
  project_dir: "tests/fixtures/native_jni_sample"
  verify_source_immutability: true

output:
  dir: "./dist/protected"
  overwrite_existing: true

android:
  gradle_task: "assembleRelease"
  build_variant: "release"
  offline: true
  signing:
    enabled: true
    mode: "test_only"
    confirm_non_production: true
    keystore_path: "/path/to/disposable_test.jks"
    key_alias: "appshield_test"
    keystore_password_env: "APPSHIELD_TEST_KS_PASS"
    key_password_env: "APPSHIELD_TEST_KS_PASS"

native_protection:
  enabled: true
  mode: "protect"
  abis:
    - "arm64-v8a"
    - "x86_64"
  enforce_16k_alignment: true
  verify_16k_compliance: true
  enable_native_integrity: true

runtime_defense:
  enabled: true
  mode: "enforce"
  verify_native_integrity: true
  detect_debugger: true
  detect_instrumentation: true
  detect_environment_tampering: true
  auto_init_provider: true

licensing:
  enabled: true
  mode: "enforce"
  license_path: "./appshield_license.json"
  public_key_path: "./lic_pub.b64"
```

---

## 4. Protect and Verify

```bash
# Protect an APK or AAB (fr-021 profile: standard | enhanced | maximum)
appshield protect -c appshield.yaml --profile maximum --output-dir dist/protected --mapping-out mapping.txt --native-symbols-out native_symbols
appshield protect -c appshield.yaml --format aab --output-dir dist/protected --mapping-out mapping.txt --native-symbols-out native_symbols

# Optional: sign portable evidence bundle and verify with separately trusted public key
appshield protect -c appshield.yaml --format aab --evidence-signing-key keys/evidence_private.pem --output-dir dist/protected --mapping-out mapping.txt --native-symbols-out native_symbols
appshield evidence sign --evidence dist/protected/native_jni_sample-release-protected.evidence.json --private-key keys/evidence_private.pem --overwrite
appshield verify dist/protected/native_jni_sample-release-protected.apk -c appshield.yaml -m mapping.txt --evidence dist/protected/native_jni_sample-release-protected.evidence.json --evidence-public-key keys/evidence_public.pem
appshield verify dist/protected/native_jni_sample-release-protected.aab -c appshield.yaml -m mapping.txt --evidence dist/protected/native_jni_sample-release-protected.evidence.json --evidence-public-key keys/evidence_public.pem
```

---

## 5. Troubleshooting, Upgrade & Uninstall

- **Missing Offline Gradle/Kotlin Cache**: Run `appshield doctor --project-dir <dir>`. For a first-time warm-up of uncached R8 or Kotlin dependencies, explicitly pass `--allow-network-dependencies` to `appshield protect`.
- **Stale Evidence Bundle**: `appshield verify` hashes the APK and rejects `.evidence.json` files whose `apk_sha256` does not match; re-run `appshield protect` to regenerate matching evidence.
- **Upgrade / Uninstall**:
```powershell
pip install --upgrade --no-index --find-links .\dist appshield-0.3.0-py3-none-any.whl
pip uninstall -y appshield
```
# Protect offline while retaining R8 mapping and unstripped native symbols privately
appshield protect -c appshield.yaml \
  --mapping-out "$HOME/.appshield/mappings/native_jni_sample/mapping.txt" \
  --native-symbols-out "$HOME/.appshield/symbols/native_jni_sample"

# Independently verify the protected APK
appshield verify dist/protected/native_jni_sample-release-protected.apk \
  -c appshield.yaml \
  -m "$HOME/.appshield/mappings/native_jni_sample/mapping.txt" \
  -o dist/protected/audit_report.json
```

### Interpreting Output
- `Protected Release Verified : YES` (`is_verified_protected: true`) confirms build completion, R8 symbol renaming (`CHK-SYM-01`), APK structure (`CHK-APK-01`), signature (`CHK-SIG-01`), alignment (`CHK-ALN-01`), and all enabled mandatory checks passed.
- `Runtime Defense (Sys D)` and `Licensing (Sys E)` report `ARTIFACT_VERIFIED_RUNTIME_NOT_EXECUTED` after build; runtime execution requires launching the APK on an Android device or emulator.
- `16 KB Page-Size (Sys C5)` reports `STATIC_AND_PACKAGING_VERIFIED_RUNTIME_NOT_VERIFIED` until tested on a 16 KB kernel device/image.

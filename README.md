# AppShield

[![CI](https://github.com/sammugdiya7-design/AppShield/actions/workflows/ci.yml/badge.svg)](https://github.com/sammugdiya7-design/AppShield/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/sammugdiya7-design/AppShield?include_prereleases)](https://github.com/sammugdiya7-design/AppShield/releases/tag/v0.5.0)
[![Python](https://img.shields.io/badge/python-%3E%3D3.10-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

AppShield is a local-first, offline-by-default CLI for hardening and verifying Android release APKs and Android App Bundles (`.aab`), with platform adapters for Windows (`.NET` / PE) and iOS (Xcode / Swift Simulator) release builds. It stages your project into a temporary workspace directory (filesystem copy isolation with SHA-256 source-immutability verification, not an OS-level kernel security sandbox), leaves the original source tree untouched, applies layered build-time protections, and verifies the compiled binary against objective checks before exporting an artifact.

It is built for Android developers and security engineers who want verifiable R8, string, asset, native, and licensing protections without cloud build plugins or automatic telemetry.

## Features

- **Gradle and R8 orchestration**: Validates release tasks (`assembleRelease`, `bundleRelease`), enforces source-tree SHA-256 immutability, injects R8 rules, aligns/signs APKs with `zipalign`/`apksigner` or signs `.aab` bundles with `jarsigner` using environment-variable passwords (`env:`).
- **Android App Bundle (`.aab`) and `bundletool` support**: Inspects `BundleConfig.pb`, multi-module DEX, native `.so`, and assets (`CHK-AAB-01`), supports `play_app_signing_cert_sha256`, and integrates with standalone `bundletool-all-1.17.2.jar` (`--bundletool`) for `validate`, `build-apks`, and `install-apks`.
- **String and asset vaults**: Encrypts targeted strings pre-R8 with OW2 ASM 9.2 (`AES/GCM/NoPadding`) and encrypts selected `assets/` files into `.enc` blobs readable in memory via `AppShieldAssetVault.openAsset`.
- **Native and JNI hardening**: Discovers CMake and `ndk-build` modules, applies `-fvisibility=hidden`, `--exclude-libs,ALL`, and `--version-script`, retains private unstripped symbols via `--native-symbols-out`, and verifies JNI bindings across R8.
- **ELF, 16 KB, and integrity checks**: Inspects ELF32/ELF64 headers, `PT_LOAD` and `PT_GNU_RELRO` 16 KB alignment, APK ZIP alignment, and per-ABI native SHA-256 manifests.
- **Runtime checks, key lifecycle, and ECDSA licensing**: Stages non-destructive debugger, instrumentation, and native-library checks alongside offline ECDSA P-256 license verification (`appshield license inspect`), key lifecycle management (`appshield keys`), a challenge-response authorization service (`appshield/server_auth.py`), and a server-side Google Play Integrity policy interface (`appshield/play_integrity.py`).
- **Framework-aware Android host support**: Detects Flutter (`3.44.6` verified) and React Native (`0.89.1` verified) projects in `appshield doctor --project-dir` and `appshield protect`, protects the Android host wrapper (R8, signing, alignment, ELF/JNI checks) while preserving plugins, `flutter_assets/`, `node_modules/`, lockfiles, and autolinking, and reports framework scope boundaries explicitly (Dart AOT and JS/Hermes bundles remain out of scope).
- **Windows and iOS adapters (`FR-031`, `FR-030`)**: Supports `platform: "windows"` (`.sln`/`.csproj` `.NET` Release build, PE32/PE32+/CLR inspection, optional dev Authenticode signing via `signtool.exe`, `windows_verification_report.json`) and `platform: "ios"` (`macOS` `Xcode` Release `iphonesimulator` build, `AppShieldHardening.xcconfig`, Mach-O/codesign/dSYM inspection, `ios_verification_report.json`).
- **Protection profiles and portable verification**: Supports `--profile standard|enhanced|maximum` and exports SHA-256-bound `.evidence.json` bundles (with optional ECDSA P-256 signatures via `--evidence-public-key`) for standalone `appshield verify` runs.

## Installation

AppShield `0.5.0` requires Python `>=3.10` (`pyyaml>=6.0`). Android protection builds also require OpenJDK 17+ (`JAVA_HOME`; JDK 21 recommended for Flutter `3.44.6` / AGP `9.0+` / React Native `0.89+`), Android SDK (`ANDROID_HOME`, Platform 34+, Build-Tools `34.0.0+`, or `35.0.0+` for 16 KB `zipalign -P 16`), Gradle `8.2+` (`8.9` for AGP `8.7.3` 16 KB AABs), and Android NDK (`30.0.16248370`) + CMake (`3.22.1`) for native code.

Install from the [`v0.5.0` GitHub Pre-release](https://github.com/sammugdiya7-design/AppShield/releases/tag/v0.5.0) (previous releases: [v0.4.0](https://github.com/sammugdiya7-design/AppShield/releases/tag/v0.4.0) / [v0.3.0](https://github.com/sammugdiya7-design/AppShield/releases/tag/v0.3.0) / [v0.2.1](https://github.com/sammugdiya7-design/AppShield/releases/tag/v0.2.1) / [v0.2.0](https://github.com/sammugdiya7-design/AppShield/releases/tag/v0.2.0) / [v0.1.0](https://github.com/sammugdiya7-design/AppShield/releases/tag/v0.1.0); PyPI is not published yet):

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install appshield-0.5.0-py3-none-any.whl
```

To check offline Gradle/ASM/bundletool caches or bootstrap them with explicit network authorization and checksum verification:

```bash
python scripts/bootstrap_deps.py --check
python scripts/bootstrap_deps.py --authorize-network
```

Run `appshield doctor -c appshield.yaml` for configuration-aware prerequisite diagnostics.

Or install from a local clone:

```powershell
pip install -e .
# With test and lint tools:
pip install -e ".[dev]"
```

## Quick start

Check local prerequisites against your Android project:

```bash
appshield --version
appshield doctor --project-dir tests/fixtures/sample_android_gradle_project
```

Generate an offline ECDSA P-256 license keypair and sign a license (keep the private key outside your repository and APK):

```bash
appshield license keygen --private-out lic_priv.b64 --public-out lic_pub.b64
appshield license sign \
  --private-key lic_priv.b64 \
  --public-key lic_pub.b64 \
  --package-name com.example.app \
  --cert-sha256 <64-char-hex-sha256> \
  --out appshield_license.json
```

Protect a release APK or Android App Bundle (`.aab`) using a config file (and optionally a protection profile):

```bash
appshield protect -c appshield.yaml --profile maximum --output-dir dist/protected --mapping-out mapping.txt --native-symbols-out native_symbols
appshield protect -c appshield.yaml --format aab --output-dir dist/protected --mapping-out mapping.txt --native-symbols-out native_symbols
```

First-time builds that need uncached Gradle or Kotlin plugins require explicit `--allow-network-dependencies`; subsequent builds run with Gradle `--offline` by default.

## Configuration

Minimal `appshield.yaml` example (signing passwords are read from environment variables, never stored in config):

```yaml
version: "1.0"
project_name: "sample_app"
platform: "android"
profile: "enhanced"

input:
  project_dir: "./my_android_app"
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
    is_production: false
    keystore_path: "./test.jks"
    key_alias: "appshield_test"
    keystore_password_env: "APPSHIELD_TEST_KS_PASS"
    key_password_env: "APPSHIELD_TEST_KS_PASS"

data_protection:
  enabled: true
  selection_mode: "explicit"
  include_packages:
    - "com.example.app.secrets"
  vault_assets: true
```

See [docs/EXAMPLES.md](docs/EXAMPLES.md) for a full configuration including native protection, runtime checks, and licensing.

## Verification

`appshield protect` writes the signed APK or AAB, `audit_report.json`, `audit_report.md`, and `<artifact_stem>.evidence.json` to `--output-dir` while keeping `mapping.txt` and unstripped native symbols in their separate output paths. You can re-verify an APK or AAB outside the build session:

```bash
appshield protect -c appshield.yaml --evidence-signing-key keys/evidence_private.pem --output-dir dist/protected

appshield verify dist/protected/sample_app-release-protected.apk \
  -c appshield.yaml \
  -m mapping.txt \
  --evidence dist/protected/sample_app-release-protected.evidence.json \
  --evidence-public-key keys/evidence_public.pem \
  --strict

appshield verify dist/protected/sample_app-release-protected.aab \
  -c appshield.yaml \
  -m mapping.txt \
  --evidence dist/protected/sample_app-release-protected.evidence.json \
  --evidence-public-key keys/evidence_public.pem \
  --strict
```

In default mode, an unsigned `.evidence.json` sidecar binds only SHA-256 integrity (`apk_sha256`), not cryptographic authenticity: `appshield verify` reports `Evidence authenticity: UNVERIFIED`, `Protected release verified: NO`, `Result: ADVISORY` (exit `0` when advisory static checks pass). Pass `--strict` to require trusted `AUTHENTICATED` evidence (`--evidence-signing-key` on `protect`, or `appshield evidence sign`, plus `--evidence-public-key` on `verify`) and exit non-zero whenever evidence is missing, unauthenticated, invalid, or incomplete. Checks that require build-session-only secrets (such as the ephemeral runtime HMAC key) are reported honestly as missing rather than faked.

## Compatibility

- **Verified Android toolchains**:
  - `AGP 8.2.2` + `Gradle 8.2` + `Kotlin 1.9.22` + `OpenJDK 17` + `compileSdk 34` (APK & AAB, offline-verified, `x86_64` emulator runtime-verified across Systems A–E).
  - `AGP 8.7.3` + `Gradle 8.9` + `Kotlin 2.0.21` + `OpenJDK 17` + `compileSdk 36` (APK & AAB with String Vault, offline-verified and `x86_64` emulator runtime-verified; Jetpack Compose `2.0.21` AAB offline-verified).
- **Verified project layouts**: Standard `:app`, `:app` + `:corelib` library module, product-flavor release variants (`bundleProRelease` / `proRelease`), dynamic-feature `:feature_pay` AAB (with R8; System B Vault requires single-module/base targeting), and dual-ABI (`arm64-v8a`, `x86_64`) NDK CMake builds.
- **Supported artifacts & signing**: Release APKs (`assemble*Release*`) and Android App Bundles (`bundle*Release*` `.aab`, `jarsigner` upload signing, `CHK-AAB-01`, `bundletool 1.17.2` `validate` / `build-apks` / `install-apks`). When distributing via Google Play App Signing, set `android.signing.play_app_signing_cert_sha256` to the final Play distribution certificate SHA-256 (distinct from the local upload key).
- **Bundletool setup**: Place `bundletool-all-1.17.2.jar` in `~/.appshield_cache/bundletool/`, set `APPSHIELD_BUNDLETOOL_PATH`, or pass `--bundletool <path>`. Run `appshield doctor` to verify discovery.
- **Framework scope**: AppShield detects Flutter (`pubspec.yaml` + Flutter Gradle integration) and React Native (`package.json` + React Native Gradle integration) projects via `appshield doctor --project-dir` and `appshield protect`, protecting the Android host wrapper (R8, signing, alignment, ELF/JNI checks) while preserving Dart assets, Flutter plugins, `package.json`/lockfiles, and autolinking. End-to-end APK, AAB, `bundletool`, and API 34 `x86_64` emulator runtime validation is verified for Flutter `3.44.6` and React Native `0.89.1`. Dart AOT (`libapp.so`) and JavaScript/Hermes (`index.android.bundle`) application logic remain outside Java/Kotlin R8 and String Vault scope. See [docs/FRAMEWORK_COMPATIBILITY.md](docs/FRAMEWORK_COMPATIBILITY.md).
- **Migrating from v0.1.0**: Existing APK `appshield.yaml` configs work unchanged (`artifact_format: apk` is the default). To produce a protected `.aab`, pass `--format aab` (or set `android.artifact_format: aab` and `android.gradle_task: bundleRelease`).
- **Module exclusions**: `exclude_modules` and `exclude_packages` keep third-party and excluded modules out of transform scope.
- **Unsupported**: `debug` builds, standalone precompiled APKs without Gradle source context, Windows IL obfuscation (Obfuscar), Apple Distribution signing / physical iOS device execution (Simulator unsigned builds only), and Swift symbol obfuscation.

## Windows, iOS, and Authorization Backend

- **Windows (`.NET` / PE)**: Requires `.NET 8+ SDK` (and Windows SDK `signtool.exe` for optional Authenticode signing). Set `platform: "windows"` in `appshield.yaml` and run `appshield protect -c appshield.yaml` to produce `windows_release/` and `windows_verification_report.json`.
- **iOS (`Xcode` / Swift Simulator)**: Requires `macOS` with `Xcode`, `xcrun`, `codesign`, and `dsymutil`. Set `platform: "ios"` in `appshield.yaml` and run `appshield protect -c appshield.yaml` to produce the Simulator `.app` bundle and `ios_verification_report.json`.
- **Authorization backend (`deploy/Dockerfile`)**: Run `python -m appshield.auth_server_app` (or the container in `deploy/Dockerfile`) with `APPSHIELD_AUTH_MODE=production`, SQLite persistence (`APPSHIELD_AUTH_DB_PATH`), TLS certificates (`APPSHIELD_AUTH_TLS_CERT_PATH` / `APPSHIELD_AUTH_TLS_KEY_PATH`), ECDSA P-256 signing keys, and `APPSHIELD_AUTH_ADMIN_TOKEN`. See [docs/PRODUCTION_DEPLOYMENT.md](docs/PRODUCTION_DEPLOYMENT.md).

## Limitations

Client-side protections running on user-controlled devices raise the reverse-engineering cost, but they are not unbreakable:

- **Public-key replacement (`FND-SYS-E-01`, high)**: In client-only offline builds, an attacker can unpack the APK, replace the embedded ECDSA public key and expected signing certificate, re-sign the APK, and forge a matching license. Closing this requires deploying an external trusted authorization server and platform attestation.
- **Client-side key shares (`FND-SYS-D-01`, medium)**: XOR-split HMAC and asset-vault shares embedded in DEX bytecode are obfuscated consistency checks, not hardware secrets.
- **Server authorization & Play Integrity**: `appshield/auth_server_app.py` provides a production-structured SQLite/TLS authorization backend and `appshield/play_integrity.py` implements Google Play Integrity token decoding, but hosted production deployment and live Google Play Integrity / Google Hardware Key Attestation verification remain unvalidated without external Play Console, Google Cloud, and physical hardware credentials.
- **Unverified environments & deferred capabilities**: Physical ARM64 / StrongBox hardware runtime (genuine 16 KB `x86_64` API 35 emulator runtime and modern AGP `8.7.3` alignment are verified, while legacy AGP `8.2.2` requires toolchain upgrade for 16 KB packaging), live Frida instrumentation resistance, numeric constant obfuscation, Windows IL obfuscation, and physical iOS distribution remain unverified or deferred.

## Documentation

- [docs/EXAMPLES.md](docs/EXAMPLES.md) — End-to-end configuration, profiles, and troubleshooting
- [docs/PRODUCTION_DEPLOYMENT.md](docs/PRODUCTION_DEPLOYMENT.md) — Authorization server, Play Integrity, key lifecycle, and migration
- [docs/REQUIREMENTS_TRACEABILITY_V050.md](docs/REQUIREMENTS_TRACEABILITY_V050.md) — PRD requirements traceability matrix
- [ARCHITECTURE.md](ARCHITECTURE.md) — Technical architecture and subsystem boundaries
- [PRD.md](PRD.md) — Product requirements and completion status
- [CHANGELOG.md](CHANGELOG.md) — Release history
- [docs/SYSTEM_F_INDEPENDENT_SECURITY_AUDIT.md](docs/SYSTEM_F_INDEPENDENT_SECURITY_AUDIT.md) — Independent adversarial attack audit
- [docs/FINAL_PRODUCTION_READINESS_AUDIT.md](docs/FINAL_PRODUCTION_READINESS_AUDIT.md) — System G readiness assessment

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, offline testing rules, and required quality gates (`ruff`, `mypy`, `bandit`, `pytest`).

## Security

Private vulnerability reporting is enabled via GitHub Security Advisories. See [SECURITY.md](SECURITY.md) for reporting instructions and disclosure scope.

## License

MIT. See [LICENSE](LICENSE).

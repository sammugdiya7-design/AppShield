# Changelog

All notable changes to AppShield are documented in this file.

## [0.2.0] — Android App Bundle (AAB) & Compatibility Expansion (v0.2.0-dev)

> **Status**: Development candidate on `v0.2.0-dev` (unreleased).

### Added
- **System I (Android App Bundle `.aab` Support)**:
  - Added `appshield/artifacts.py` (`detect_artifact_kind`, `describe_artifact`) distinguishing `apk`, `aab`, `apks`, and `split_apk`.
  - Added `appshield/aab.py` (`inspect_aab`, `inspect_aab_dex`, `inspect_aab_dex_raw_strings`, `inspect_aab_dex_vault_evidence`) for pure-Python inspection of `BundleConfig.pb`, multi-module `*/dex/classes*.dex`, `*/lib/<abi>/*.so`, and assets.
  - Added `android.artifact_format: apk|aab` and `android.signing.play_app_signing_cert_sha256` to `appshield/config.py`, plus `--format {apk,aab}` on `appshield protect`.
  - Added `locate_build_aab`, `validate_aab_file` (`appshield/gradle.py`), `find_jarsigner`, `sign_aab`, `verify_aab_signature`, `sign_and_verify_aab` (`appshield/signing.py`), and `CHK-AAB-01` (`appshield/verify.py`).
  - Updated `appshield/dex.py`, `appshield/native_discovery.py`, `appshield/asset_vault.py`, and `appshield/evidence_bundle.py` to support `.aab` archives (`<module>/dex/`, `<module>/lib/`, `<module>/assets/`, `BUNDLE-METADATA/` filtering).
- **System J (`bundletool` Integration)**:
  - Added `appshield/bundletool.py` (`BUNDLETOOL_PINNED_VERSION = "1.17.2"`) for `bundletool` discovery, `validate`, `build-apks` (`universal`, `default`, `device_spec`), `get-device-spec`, and `install-apks`, with offline missing-tool diagnostics in `appshield doctor` and `--bundletool <PATH>` on `appshield protect`.
- **System K & L (Modern Toolchain & Framework Assessment)**:
  - Updated `appshield/doctor.py` to accept Android SDK Platform 34+ (`android-34`, `android-36`, `android-36.1`) and Build-Tools 34.0.0+ (`34.0.0`, `36.0.0`).
  - Verified local Flutter `3.44.6` / Dart `3.12.2` and Node.js `v24.13.0` availability for Android wrapper compatibility assessment.

### Known Limitations (v0.2.0-dev)
- Standalone `bundletool-all-1.17.2.jar` is not installed locally (acquisition requires network authorization from `https://github.com/google/bundletool/releases/download/1.17.2/bundletool-all-1.17.2.jar`); `bundletool` commands are unit/mock-tested while `.aab` `bundleRelease`, `jarsigner`, `CHK-AAB-01`, `CHK-NAT-01`, `CHK-JNI-01`, `CHK-NAT-INT`, and standalone `verify` are live-verified.
- Physical ARM64 hardware runtime, 16 KB `ps16k` runtime, live Play Integrity, hosted backend, FR-022 numeric/TEE scope, FR-030 (iOS), and FR-031 (Windows) remain deferred.

## [0.1.0] — Release Candidate (Controlled Release Readiness)

> **Status**: Unreleased / Controlled Release Candidate (`READY WITH DOCUMENTED LIMITATIONS`).

### Added
- **System A (Core Android Orchestrator)**: Ephemeral staging sandbox, source SHA-256 immutability verification, R8 minification/obfuscation integration, environment-variable keystore signing (`apksigner` / `zipalign`), and empirical verification (`CHK-BLD-01`, `CHK-APK-01`, `CHK-SYM-01`, `CHK-SIG-01`, `CHK-ALN-01`, `CHK-STR-01`, `CHK-CMP-01`).
- **System B (AES-256-GCM String & Asset Vault)**: Pre-R8 OW2 ASM 9.2 bytecode transformation and runtime AES-256-GCM string decryption (`CHK-VLT-01`) with strict module ownership/exclusion enforcement, plus FR-023 encrypted asset vaulting (`vault_assets: true`, `AppShieldAssetVault.openAsset`, `.enc` + `appshield_asset_vault.json`).
- **FR-021 Protection Profiles & Portable Verification Evidence**: Added `--profile standard|enhanced|maximum` (`appshield.yaml` `profile:` + CLI override) and SHA-256-bound portable `.evidence.json` bundles (`appshield verify --evidence` / optional ECDSA P-256 `--evidence-public-key` provenance).
- **System C (C0–C6 Native Hardening)**: Offline NDK/CMake/LLVM toolchain diagnostics (`doctor`), multi-module CMake/ndk-build discovery, pure-Python ELF32/ELF64 parser, symbol visibility & export control (`-fvisibility=hidden`, `--exclude-libs,ALL`, `--version-script`, `-ffile-prefix-map`, `--native-symbols-out`, `CHK-NAT-01`), R8/JNI binding verification (`CHK-JNI-01`), 16 KB static ELF/RELRO/ZIP alignment (`CHK-NAT-16K`), and native integrity manifest (`CHK-NAT-INT`).
- **System D (Runtime Defense)**: Auto-initialized `AppShieldRuntimeInitProvider`, `libappshield_rtd.so` (`dl_iterate_phdr`, `TracerPid`, thread/env scan), and non-destructive `RTD-SIG-01`, `RTD-NAT-01`, `RTD-DBG-01`, `RTD-INS-01` checks (`CHK-RTD-01`).
- **System E (Asymmetric Licensing, Authenticity & Reference Server)**: Offline ECDSA P-256 (`SHA256withECDSA`) keygen/sign/verify (`appshield license`), strict duplicate-key-rejecting JSON parsers, `AppShieldLicenseVerifier` (`RTD-LIC-01`), optional `server_authorization` config interface, locally testable `ReferenceAuthorizationServer` (`appshield/server_auth.py` challenge-response protocol), and `CHK-LIC-01` / `CHK-AUTH-01`.
- **System F & G (Adversarial Lab & Remediation)**: Independent `appshield/attack_lab.py` framework, `RTD-NAT-01` `ZipFile` `lib/<abi>/*.so` injection check, and comprehensive audit reports under `docs/`.

### Known Limitations
- Physical ARM64 hardware runtime, 16 KB guest kernel (`ps16k`) runtime, live Frida hooking, JADX audit, hosted production backend deployment, live Google Play Integrity integration, FR-022 numeric/TEE vaulting, FR-030 (iOS), and FR-031 (Windows) remain unverified or unimplemented.
- Kotlin `.kt` (`1.9.22`) compilation is verified offline after initial `--allow-network-dependencies` cache warm-up.
- Client-only public-key replacement (`FND-SYS-E-01`, `HIGH`) remains possible without an externally deployed trusted authorization server / Play Integrity.

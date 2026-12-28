# Changelog

All notable changes to AppShield are documented in this file.

## [0.5.0] — Hardware, Verification & Architecture Remediation (`v0.5.0`)

> **Status**: Pre-release `v0.5.0` (verified locally across all 5 quality gates and remotely across CI, Android Runtime, 16 KB Page-Size Runtime, Framework Integration, and 3-run Comparative Benchmarks).

### Added & Changed
- **Verification Consistency & Strict Mode (Stage C1)**:
  - Unified terminal, JSON, and CLI exit-code semantics in `appshield/verify_policy.py` and `appshield/verification/`; added `appshield verify --strict` requiring `AUTHENTICATED` signed evidence (`exit 1` otherwise) while preserving advisory default behavior (`Result: ADVISORY`, `exit 0`).
- **Developer Experience & Doctor Discovery (Stage C1)**:
  - Updated `appshield/gradle.py` and `appshield/doctor.py` to detect AGP-managed R8 (`com.android.tools.build:builder`) alongside standalone `com.android.tools:r8`, and added deterministic SDK fallback discovery (`ANDROID_HOME` -> `ANDROID_SDK_ROOT` -> `local.properties` -> `LOCALAPPDATA\Android\Sdk` / `$HOME/Android/Sdk`).
- **Architecture Decomposition & Test Quality (Stages C2–C3)**:
  - Decomposed `appshield/verify.py` into `appshield/verification/` (`models.py`, `artifact_checks.py`, `dex_checks.py`, `native_checks.py`, `runtime_checks.py`, `engine.py`) with a backward-compatible facade, and extracted `android_preflight.py` and `android_export.py` from `appshield/adapters/android.py`.
  - Classified all `575` tests with `pytest` tier markers (`531` `unit`, `44` `jvm`, `0` unclassified) with an automated AST guard, lifted coverage to `86.87%`, and added `.github/ISSUE_TEMPLATE/` and `PULL_REQUEST_TEMPLATE.md`.
- **System AG (Physical ARM64 Validation Tooling)**:
  - Added non-destructive `scripts/validate_physical_arm64.sh` and `docs/HARDWARE_VALIDATION.md` runbook (physical ARM64 hardware execution remains unverified).
- **System AH (16 KB Page-Size Runtime Validation)**:
  - Added `scripts/validate_16k_runtime.sh` (`getconf PAGE_SIZE == 16384`) and `.github/workflows/page-size-16k.yml` (verified on API 35 `x86_64` `emu64xa16k` with AGP `8.7.3`).
- **System AI–AL (Key Lifecycle, SQLite Auth Store, Play Integrity & 3-Run Benchmarks)**:
  - Added `validate_key_registry_integrity` and `assess_android_keystore_readiness` in `appshield/key_lifecycle.py`, `SQLiteAuthStore` in `appshield/auth_store.py`, `check_play_integrity_readiness` in `appshield/play_integrity.py`, `SandboxManager` stage timing instrumentation + parallel SHA-256 hashing, and 3-run clean-build comparative benchmarks in `scripts/ci_benchmark_runner.py` and `docs/BENCHMARKS.md`.

## [0.4.0] — Framework Compatibility Expansion (`v0.4.0-dev`)

> **Status**: Pre-release `v0.4.0` (verified locally and across CI, Android Runtime Validation, and Framework Integration Validation).

### Added & Changed
- **Systems Z & AA (Flutter & React Native Android Integration)**:
  - Added `appshield/framework_discovery.py` (`discover_framework_project`, `build_framework_capability_matrix`) to detect Flutter (`pubspec.yaml` + `android/` Flutter Gradle integration) and React Native (`package.json` + `android/` React Native Gradle integration) projects and emit explicit capability matrices separating Android host protection from Dart/JS/Hermes application logic.
  - Added `appshield/adapters/flutter.py` (`FlutterAndroidAdapter`) and `appshield/adapters/react_native.py` (`ReactNativeAndroidAdapter`) to stage full framework trees, preserve lockfiles/assets/plugins/autolinking, delegate Android host protection to `AndroidPipelineAdapter`, and verify original source-tree immutability.
- **System AB (Multi-Module & Dynamic Features)**:
  - Updated `appshield/data_protection.py` so centralized root AGP projects with a single `:app` module and `com.android.dynamic-feature` module(s) no longer raise false `DUPLICATE_VAULT_RISK` diagnostics while still reporting dynamic-feature DEX as outside base-app Vault scope.
- **Systems AC, AD & AE (Toolchain Compatibility, Doctor, Reporting & CI)**:
  - Added `evaluate_toolchain_compatibility` and `get_framework_toolchain_reports` in `appshield/doctor.py`, and wired framework detection + setup guidance into `appshield doctor --project-dir` and `appshield protect`.
  - Updated `appshield/verify_formatters.py` to render framework scope boundaries in terminal and Markdown verification reports.
  - Added `tests/test_v040_framework_compatibility.py` and `.github/workflows/framework-integration.yml` (local CI definition; not yet remotely executed).

## [0.3.0] — Production Readiness & Architecture (`v0.3.0-dev`)

> **Status**: Release candidate on `v0.3.0-dev` (unreleased locally).

### Added & Changed
- **System T (Production Authorization Architecture)**:
  - Added `AuthorizationPolicy` (`fail_closed` vs. bounded `grace_window` outage fallback via `evaluate_outage_fallback`), privacy-redacted operational audit events (`audit_events`), `GET /v1/ready` readiness reporting, and strict HTTP `Content-Length` / `max_request_bytes` / per-IP rate limiting in `appshield/server_auth.py`.
- **System U (Google Play Integrity Server-Side Interface)**:
  - Added `appshield/play_integrity.py` (`PlayIntegrityPolicy`, `PlayIntegrityEvaluation`, `evaluate_play_integrity_payload`, `GooglePlayIntegrityClient`) wired into `ServerAuthorizationService.authorize`, explicitly distinguishing fixture evaluation from live Google API calls and failing closed when credentials are unconfigured.
- **System V & W (Key Lifecycle & Licensing Reliability)**:
  - Added `appshield/key_lifecycle.py` (`KeyRegistry`, role separation across `license_signing`, `evidence_signing`, `apk_upload_signing`, `server_auth_signing`, `rotate_ecdsa_keypair`, `revoke_key`, `assess_hardware_backed_keystore`) and `appshield keys {register,rotate,revoke,list,assess-hardware}` CLI commands.
  - Added `renew_signed_license`, `inspect_license_status`, `revoked_key_ids` enforcement in `verify_signed_license_text`, and `appshield license inspect` CLI diagnostics.
- **System X (Incremental Architectural Decomposition)**:
  - Extracted `appshield/verify_formatters.py` and `appshield/verify_policy.py` from `appshield/verify.py` with backward-compatible re-exports.
- **System Y (Integration Testing, CI Hardening & Documentation)**:
  - Added `tests/test_v030_production_readiness.py`, narrowed KVM permissions in `.github/workflows/android-runtime.yml` via `setfacl`, and added [docs/PRODUCTION_DEPLOYMENT.md](docs/PRODUCTION_DEPLOYMENT.md) and [docs/REQUIREMENTS_TRACEABILITY_V030.md](docs/REQUIREMENTS_TRACEABILITY_V030.md).

## [0.2.1] — Comprehensive Security, Packaging & Reliability Remediation (`v0.2.1-dev`)

> **Status**: Release candidate on `v0.2.1-dev` (unreleased locally).

### Fixed & Added
- **System O (Key Management & Evidence Trust)**:
  - Hardened `generate_ecdsa_keypair` (`appshield/licensing.py`) with symlink rejection, `0o700` temp staging, `0o600` POSIX permissions, and Windows `icacls` current-user-only ACLs (`set_private_key_permissions`).
  - Added `appshield evidence sign` and `appshield evidence verify` CLI commands plus `--evidence-signing-key` on `appshield protect`.
  - Fixed `cmd_verify` and `VerificationEngine.run_all_checks` (`appshield/verify.py`) so `UNVERIFIED_SIDECAR` and `MISSING` evidence never produce `is_verified_protected = True` or `"Verified Protected Release: YES"`, while preserving advisory `STATIC_PASSED` (exit code `0`) when static checks pass.
- **System P (Configuration & Input Reliability)**:
  - Fixed Boolean parsing in `appshield/config.py` (`_require_bool`) so non-boolean strings/integers (`"false"`, `1`, etc.) raise `ConfigValidationError` with exact field names instead of silently coercing via `bool(...)`.
  - Enforced strict nested schema validation and overwrite/symlink protection in `appshield/evidence_bundle.py`.
  - Added `appshield/archive_safety.py` (`validate_zip_limits`, `read_zip_entry_bounded`, `safe_extract_zip`) and integrated bounded reads across `dex.py`, `aab.py`, and `attack_lab.py`.
- **System Q (Packaging & Dependency Reliability)**:
  - Removed the undeclared `typing_extensions` import on Python 3.10 from `appshield/sandbox.py`, keeping `pyyaml>=6.0` as the sole runtime dependency.
  - Added configuration-aware prerequisite checks to `appshield/doctor.py` (`Build-Tools 35.0.0+` for 16 KB `zipalign -P 16`, AAB `jarsigner`/`bundletool`, NDK/CMake for native compile) and `appshield doctor -c`.
  - Added `scripts/bootstrap_deps.py` (`--check` offline inspection and `--authorize-network` checksum-verified download).
- **System R & S (Testing, CI & Documentation)**:
  - Added pytest tier markers (`unit`, `jvm`, `android_build`, `android_runtime`) and `fail_under = 80` coverage threshold in `pyproject.toml`.
  - Updated `.github/workflows/ci.yml` with clean runtime-only wheel install checks and Windows (`windows-latest`) CI coverage.
  - Added [docs/ARCHITECTURAL_IMPROVEMENT_PLAN.md](docs/ARCHITECTURAL_IMPROVEMENT_PLAN.md) and reconciled `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and `docs/EXAMPLES.md`.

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

### Verified in v0.2.0-dev
- **Live `bundletool 1.17.2` validation**: Acquired official `bundletool-all-1.17.2.jar`, verified `bundletool validate` (`exit_code=0`), universal `.apks` generation + `appshield verify universal.apk` (`rc=0`), `Pixel_7` (`sdkVersion: 37`) `get-device-spec`, device-targeted split `.apks` (`splits/base-master.apk`, `splits/base-x86_64.apk`), `bundletool install-apks`, cold launch (`Status: ok`, `pid=2926`), and AAB + APKS hash binding in `.evidence.json`.
- **Modern Android toolchain & runtime**: Validated `AGP 8.7.3` + `Gradle 8.9` + `Kotlin 2.0.21` + `compileSdk 36` + `OpenJDK 17` + System B String Vault across offline APK (`assembleRelease`), offline AAB (`bundleRelease`), `bundletool` split APK installation, and `Pixel_7` runtime execution (`VaultTokenLen=32`).
- **Combined Systems A–E AAB**: Validated combined String Vault, Asset Vault (`openAsset`), C3/C4/C6 native+JNI+integrity, System D `AppShieldRuntimeDefense`, and System E ECDSA licensing in a single `bundleRelease` AAB (`270,445 bytes`), `bundletool` split APKs, and `Pixel_7` runtime execution (`DEVELOPMENT_VALID`, `RTD_REPORT` `VERIFIED`, `NATIVE_JNI_OK:49`).
- **Project & framework compatibility**: Verified `:app` + `:corelib` library module, `proRelease` product-flavor AAB, dynamic-feature `:feature_pay` AAB (R8), and Jetpack Compose (`2.0.21` plugin + `material3`) AAB (`1,603,625 bytes`, `97.9%` R8 renaming, `CHK-VLT-01` `PASS` after fixing hyphenated Compose class/method/field names in `appshield/mapping.py`).
- **AAB verification fixes**: Added `verify_artifact_signature` (`signing.py`) with `keytool -printcert -jarfile` SHA-256 extraction and `<module>/assets/` lookup in `runtime_defense.py`, `licensing.py`, and `native_integrity.py`.
- **Framework assessment**: Assessed Flutter `3.44.6` / Dart `3.12.2` Android wrapper layout (`includeBuild`, AGP `9.0.1`, Kotlin `2.3.20`, `gradle-9.1.0-all.zip`, Dart AOT `libapp.so` outside R8/Vault scope) and verified React Native CLI is not installed.

### Known Limitations (v0.2.0-dev)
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

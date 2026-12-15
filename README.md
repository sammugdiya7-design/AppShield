# AppShield

**Version `0.1.0` — Release Candidate / Controlled Release Readiness**

AppShield is a local-first, offline-by-default Android application hardening, inspection, and verification CLI written in Python. It orchestrates R8 code obfuscation, AES-256-GCM bytecode string vaulting, Android NDK/CMake native symbol control, JNI compatibility checks, 16 KB ELF/ZIP alignment verification, runtime integrity monitoring, and ECDSA P-256 offline licensing inside isolated staging workspaces—without telemetry or automatic external uploads.

> [!NOTE]
> **Android Only in `0.1.0`**: AppShield targets **Android Gradle projects** (`assemble*Release*` APK builds). iOS and Windows targets are planned roadmap items and are rejected during configuration validation.

---

## Capabilities (Implemented & Verified Scope)

AppShield strictly separates **protection** (build-time transformation), **detection** (runtime signals), **inspection** (static ELF/DEX/APK analysis), and **verification** (objective pass/fail checks).

| Layer | Capability | Type | Verified Scope |
|---|---|---|---|
| **System A** | R8 obfuscation orchestration, isolated staging sandbox, source SHA-256 immutability, dual-evidence `CHK-SYM-01`, `CHK-APK-01`, `CHK-SIG-01`, `CHK-ALN-01` | Protection & Verification | Offline Gradle 8.2 / AGP 8.2.2 / R8 8.2.47 APK builds |
| **System B** | Pre-R8 OW2 ASM 9.2 bytecode transformation & AES-256-GCM String Vault (`CHK-VLT-01`) | Protection & Verification | Java & multi-module `:app`+`:core_lib`+`:shared_jvm` builds; live Android 37 ART `AEADBadTagException` tamper proof |
| **System C1–C2** | Offline NDK/CMake/Ninja/LLVM diagnostics (`doctor`), multi-module native discovery, pure-Python ELF32/ELF64 inspection | Inspection | NDK r30 (`30.0.16248370`), CMake `3.22.1`, `llvm-readelf`/`llvm-nm` parity |
| **System C3–C4** | `-fvisibility=hidden`, `--exclude-libs,ALL`, `--version-script`, `-ffile-prefix-map`, `--native-symbols-out`, R8 JNI keep rules (`CHK-NAT-01`, `CHK-JNI-01`) | Protection & Verification | Dual-ABI (`arm64-v8a`, `x86_64`) builds & `Pixel_7` `x86_64` JNI runtime |
| **System C5–C6** | 16 KB `PT_LOAD` / `PT_GNU_RELRO` / `zipalign -P 16` verification (`CHK-NAT-16K`) and SHA-256/Build-ID integrity manifest (`CHK-NAT-INT`) | Inspection & Verification | Dual-ABI static/ZIP 16 KB alignment & APK tamper detection |
| **System D** | Auto-initialized `AppShieldRuntimeInitProvider`, `libappshield_rtd.so` (`dl_iterate_phdr`, `TracerPid`, thread/env scan), `RTD-SIG-01`/`RTD-NAT-01`/`RTD-DBG-01`/`RTD-INS-01` (`CHK-RTD-01`) | Detection & Verification | Live `Pixel_7` `x86_64` startup, re-signed APK detection, & unloaded injected `.so` detection |
| **System E** | Offline ECDSA P-256 (`SHA256withECDSA`) license keygen/sign/verify (`appshield license`), `AppShieldLicenseVerifier`, `CHK-LIC-01`, `CHK-AUTH-01` | Protection & Verification | Offline keygen/sign/verify + `Pixel_7` `VALID`/`INVALID_SIGNATURE`/`EXPIRED`/`MISSING`/`CERT_MISMATCH` |
| **System F** | Independent adversarial attack lab (`appshield/attack_lab.py`) using external `llvm-readelf`, `llvm-nm`, `dexdump`, `apksigner`, `zipalign` | Adversarial Testing | 18 scenarios evaluated; confirmed `FND-SYS-E-01` (`HIGH`) client-only bypass |

---

## Installation (Windows Verified)

**Requirements**:
- Python `>=3.10` (tested on Python `3.14.5`)
- Single runtime dependency: `pyyaml>=6.0`
- For Android builds: OpenJDK 17 (`JAVA_HOME`), Android SDK (`ANDROID_HOME`, Platform 34, Build-Tools `34.0.0`/`36.0.0`), Gradle `8.2+`, and (for native C/C++) Android NDK (`30.0.16248370`) + CMake (`3.22.1`).

### Install from Wheel (Online or Offline)

```powershell
# 1. Create and activate an isolated virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install the built wheel (offline)
pip install --no-index --find-links .\dist appshield-0.1.0-py3-none-any.whl
```

### Install from Source (Editable)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e .
# With development/test tools:
pip install -e ".[dev]"
```

---

## Quick Start

```bash
# Check installed version and architecture summary
appshield --version
appshield info

# Inspect local Java, Android SDK, Gradle offline cache, and NDK/LLVM tools
appshield doctor --project-dir tests/fixtures/sample_android_gradle_project

# View CLI help for protection and verification
appshield protect --help
appshield verify --help

# Generate an offline ECDSA P-256 license keypair, sign a license, and verify it
appshield license keygen --private-out lic_priv.b64 --public-out lic_pub.b64
appshield license sign --private-key lic_priv.b64 --public-key lic_pub.b64 \
  --package-name com.example.app --cert-sha256 <64-char-hex-sha256> \
  --out appshield_license.json
appshield license verify --license appshield_license.json --public-key lic_pub.b64 \
  --package-name com.example.app --cert-sha256 <64-char-hex-sha256>

# Protect and verify a release APK offline (exports portable .evidence.json alongside the APK)
appshield protect -c appshield.yaml --output-dir dist/protected --mapping-out mapping.txt
appshield verify dist/protected/sample-release-protected.apk -c appshield.yaml -m mapping.txt --evidence dist/protected/sample-release-protected.evidence.json
```

See [docs/EXAMPLES.md](docs/EXAMPLES.md) for a complete end-to-end walkthrough and sample `appshield.yaml`.

---

## Android Compatibility

- **Supported**: Android Gradle Projects (`gradlew` or system `gradle` `8.2+`) with AGP `8.2.2`, `minifyEnabled true`, and release APK tasks (`assembleRelease`). Verified across single-module Java, multi-module `:app`+`:core_lib`+`:shared_jvm`, Groovy DSL, Kotlin DSL (Java sources), dual-ABI (`arm64-v8a`, `x86_64`) NDK CMake projects, and combined Systems A–E single-APK builds.
- **Explicit Exclusions**: `exclude_modules` and `exclude_packages` preserve third-party and excluded module ownership.
- **Unsupported / Unverified**:
  - Android App Bundles (`bundle*` / `.aab`), `debug` tasks, and standalone precompiled APKs without Gradle source context.
  - Offline Gradle compilation of `.kt` Kotlin application sources when `org.jetbrains.kotlin:kotlin-gradle-plugin` is absent from the local Gradle cache.
  - Physical ARM64 hardware runtime and genuine 16 KB guest kernel (`ps16k`) runtime execution.

---

## Security Limitations & Threat Model

> [!WARNING]
> **AppShield is NOT hack-proof or impossible to bypass.** Client-side code executing on user-controlled Android devices can always be analyzed, patched, or hooked by a sufficiently capable attacker.

Prominent documented limitations in `0.1.0`:
- **Public-Key Replacement Bypass (`FND-SYS-E-01`, HIGH)**: Offline ECDSA P-256 license verification cannot prevent an attacker from unpacking the APK, replacing the embedded public key (`PUBLIC_KEY_B64`) and expected signing certificate, re-signing the APK, and signing a forged license with their own key. This was empirically demonstrated on `Pixel_7` during System F testing.
- **Server-Side Trust Boundary**: `appshield/server_auth.py` implements a locally testable ECDSA P-256 challenge-response `ReferenceAuthorizationServer` for `licensing.server_authorization`, but **no hosted production backend is deployed** and client-only builds remain vulnerable to `FND-SYS-E-01` unless backed by an external trusted server.
- **Google Play Integrity Is Not Implemented**: `play_integrity_enabled` is a documented hook point only and is **not** implemented or verified.
- **Client-Side Runtime HMAC Shares (`FND-SYS-D-01`, MEDIUM)**: XOR-split HMAC shares inside `AppShieldRuntimeDefense.java` are obfuscated, not secret against DEX reverse engineering.
- **Unverified Dynamic Tooling**: Live Frida hooking resistance and interactive JADX decompilation audits have not been run in this environment (`frida` and `jadx` absent).

---

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — Systems A–G technical architecture and security boundaries
- [PRD.md](PRD.md) — Product requirements and milestone status
- [SECURITY.md](SECURITY.md) — Supported versions, vulnerability reporting, and known findings
- [CHANGELOG.md](CHANGELOG.md) — `0.1.0` release candidate notes
- [CONTRIBUTING.md](CONTRIBUTING.md) — Development rules, offline testing, and quality gates
- [docs/EXAMPLES.md](docs/EXAMPLES.md) — Quick-start configuration and CLI walkthrough
- [docs/SYSTEM_F_INDEPENDENT_SECURITY_AUDIT.md](docs/SYSTEM_F_INDEPENDENT_SECURITY_AUDIT.md) — 18-scenario adversarial attack audit
- [docs/FINAL_PRODUCTION_READINESS_AUDIT.md](docs/FINAL_PRODUCTION_READINESS_AUDIT.md) — System G release readiness report

---

## License

Licensed under the **MIT License**. See [LICENSE](LICENSE).

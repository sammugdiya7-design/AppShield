# Security Policy

## Supported Versions

| Version | Status | Notes |
|---|---|---|
| `0.5.0` | Development candidate (`v0.5.0-dev`) | SQLite authorization persistence, key registry integrity validation, Play Integrity readiness helper, physical ARM64 validation script, API 35 `x86_64` 16 KB emulator runtime verified; physical ARM64 hardware runtime remains unverified |
| `0.4.0` | Pre-release | Flutter (`3.44.6`) & React Native (`0.89.1`) Android host support, framework-aware discovery/reporting, dynamic-feature base-module Vault refinement; Dart AOT and JS/Hermes remain out of scope |
| `0.3.0` | Pre-release | Production authorization policy, Play Integrity server interface, key lifecycle registry (`appshield keys`), and license renewal/inspection |
| `0.2.1` | Pre-release | Hardened key permissions, evidence trust semantics, bounded ZIP/DEX parsing, clean Python 3.10+ packaging, Linux KVM Android runtime CI |
| `0.2.0` | Pre-release | Android APK & AAB (`bundletool 1.17.2`) protection; see documented limitations below |
| `0.1.0` | Historical Release | Initial Android APK release |

---

## Reporting a Vulnerability

> [!IMPORTANT]
> **Private Vulnerability Reporting Enabled**: Please report security vulnerabilities privately through GitHub Security Advisories at:
> https://github.com/sammugdiya7-design/AppShield/security/advisories/new
>
> Do **not** open public GitHub issues for undisclosed security vulnerabilities.

When reporting a vulnerability, please include:
1. AppShield version (`appshield --version`) and host OS / JDK / Android SDK / NDK versions.
2. Affected subsystem (e.g., R8 orchestration, System B Vault, System C ELF/JNI, System D runtime defense, System E licensing, or CLI/sandbox).
3. Minimal reproduction steps and sanitized `audit_report.json` or logcat output (never attach production signing keystores, private keys, or `.env` files).
4. Observed vs. expected security outcome.

---

## Responsible Disclosure & Security Guarantees

- AppShield **raises the work factor** for reverse engineering and provides **tamper detection signals**, but **does not guarantee** absolute protection or resistance against determined attackers.
- Client-side protections running on user-controlled devices can be bypassed by patching bytecode/native binaries, hooking runtime APIs, or replacing embedded verification keys.
- **Known High-Severity Architectural Boundary (`FND-SYS-E-01`)**: Offline ECDSA P-256 license verification (`AppShieldLicenseVerifier`) embeds only the public verification key in the APK. As verified in [docs/SYSTEM_F_INDEPENDENT_SECURITY_AUDIT.md](docs/SYSTEM_F_INDEPENDENT_SECURITY_AUDIT.md), an attacker who unpacks an APK, replaces both the embedded public key and expected signing certificate, and re-signs with a forged license can bypass client-only checks. Mitigating this requires deploying an external trusted authorization service (modeled locally by `appshield/server_auth.py` and `appshield/auth_store.py`) and live Google Play Integrity verification, which are **not hosted/integrated with live Google credentials** in local-only AppShield.
- **Known Medium-Severity Boundary (`FND-SYS-D-01`)**: System D's XOR-split HMAC shares inside `AppShieldRuntimeDefense.java` are obfuscated and recoverable from DEX bytecode.

## Key Management & Evidence Trust Boundaries

- **ECDSA P-256 Private Keys**: `appshield license keygen` stages keys in a restricted temporary directory and enforces `0600` permissions on POSIX and current-user-only ACLs (`icacls`) on Windows. Keep private keys offline, backed up in encrypted storage, and never inside project trees or `dist/`.
- **Key Rotation & Trust Anchors**: To rotate a license or evidence signing key, generate a new ECDSA P-256 keypair, update the embedded public key (for licenses) or `--evidence-public-key` trust anchor (for verification), and re-issue signed artifacts.
- **Evidence Integrity vs. Authenticity**: An unsigned `.evidence.json` sidecar (`UNVERIFIED_SIDECAR`) binds only SHA-256 integrity (`apk_sha256`). Only evidence signed with `--evidence-signing-key` / `appshield evidence sign` and verified with a separately trusted `--evidence-public-key` achieves `AUTHENTICATED` provenance. Authenticated evidence confirms build/verification provenance, not that an application is immune to reverse engineering.

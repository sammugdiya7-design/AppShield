# Security Policy

## Supported Versions

| Version | Status | Notes |
|---|---|---|
| `0.1.0` (Release Candidate) | Supported (Controlled Release) | Android Gradle `assembleRelease` pipeline; see documented limitations below |

---

## Reporting a Vulnerability

> [!IMPORTANT]
> **Owner Action Required Before Public Release**: No private security contact email or GitHub Security Advisory channel is configured in this repository yet. The repository owner must designate a private vulnerability reporting address (or enable GitHub Private Vulnerability Reporting) before publishing `0.1.0`.

When reporting a vulnerability, please include:
1. AppShield version (`appshield --version`) and host OS / JDK / Android SDK / NDK versions.
2. Affected subsystem (e.g., R8 orchestration, System B Vault, System C ELF/JNI, System D runtime defense, System E licensing, or CLI/sandbox).
3. Minimal reproduction steps and sanitized `audit_report.json` or logcat output (never attach production signing keystores, private keys, or `.env` files).
4. Observed vs. expected security outcome.

---

## Responsible Disclosure & Security Guarantees

- AppShield **raises the work factor** for reverse engineering and provides **tamper detection signals**, but **does not guarantee** absolute protection or resistance against determined attackers.
- Client-side protections running on user-controlled devices can be bypassed by patching bytecode/native binaries, hooking runtime APIs, or replacing embedded verification keys.
- **Known High-Severity Architectural Boundary (`FND-SYS-E-01`)**: Offline ECDSA P-256 license verification (`AppShieldLicenseVerifier`) embeds only the public verification key in the APK. As verified in [docs/SYSTEM_F_INDEPENDENT_SECURITY_AUDIT.md](docs/SYSTEM_F_INDEPENDENT_SECURITY_AUDIT.md), an attacker who unpacks an APK, replaces both the embedded public key and expected signing certificate, and re-signs with a forged license can bypass client-only checks. Mitigating this requires deploying an external trusted authorization service (modeled locally by `appshield/server_auth.py`) and live Google Play Integrity verification, which are **not deployed/integrated** in `0.1.0`.
- **Known Medium-Severity Boundary (`FND-SYS-D-01`)**: System D's XOR-split HMAC shares inside `AppShieldRuntimeDefense.java` are obfuscated and recoverable from DEX bytecode.

# AppShield v0.5.0 Requirements Traceability

This document tracks the status of key functional, security, and platform requirements as of AppShield `v0.5.0-dev`.

## Summary Classification

| ID / Area | Classification | Evidence / Remaining Work |
| --- | --- | --- |
| `FR-021` Protection profiles | Implemented & verified | Standard, enhanced, and maximum profiles validated in existing unit and integration tests. |
| `FR-022` Data protection (String Vault) | Partially complete | Java/Kotlin base-module AES-256-GCM String Vault verified on API 34 emulator; dynamic-feature DEX remains outside base-app Vault scope. |
| `FR-023` Asset protection | Implemented & verified | AES-256-GCM Asset Vault verified on-device in prior combined A–E APK/AAB integration runs. |
| `FR-024` Native & 16 KB compliance | Partially complete (x86_64 16 KB runtime + AGP 8.7.3 dual-ABI packaging verified) | Static ELF/RELRO/ZIP checks (`CHK-NAT-16K`) implemented with regression test rejecting `arm64-v8a` `8192` offsets. Modern AGP `8.7.3` + Gradle `8.9` fixture (`native_jni_16k_agp87`) verified `PAGE_ALIGNMENT_16K` in `BundleConfig.pb` and 16 KB alignment across both `arm64-v8a` (`16384`) and `x86_64` (`81920`) in `universal.apk`. Genuine 16 KB runtime verified on `emu64xa16k` (`PAGE_SIZE=16384`, `JNI_RESULT=NATIVE_JNI_OK:49`, `51940548524`). Physical ARM64 hardware remains externally blocked. |
| `FR-026` Security assurance | Partially complete | Independent adversarial lab (System F) and signed evidence implemented. Hardware-backed Android Keystore/StrongBox attestation requires physical TEE device. |
| `FR-028` Trusted authorization | Partially complete | `SQLiteAuthStore` persistence, migrations, online backup/restore, and audit events are integrated into `ServerAuthorizationService` (`appshield/auth_store.py`, `appshield/server_auth.py`). Play Integrity readiness helper added (`appshield/play_integrity.py`). Live Google Play Integrity and hosted production backend require external credentials/infrastructure. |
| `FR-030` iOS protection | Not implemented | Out of scope for Android-only v0.5.0; requires macOS/Xcode toolchain. |
| `FR-031` Windows protection | Not implemented | Out of scope for Android-only v0.5.0; requires Windows native protection design. |
| Physical ARM64 device validation | Externally blocked | No physical `arm64-v8a` device attached during v0.5.0. Reproducible non-destructive script added at `scripts/validate_physical_arm64.sh`. |
| Flutter & React Native host compatibility | Implemented & verified (v0.4.0 CI) | Android host wrapper builds and API 34 smoke tests verified. Dart AOT and JS/Hermes application logic remain out of scope. |
| Dynamic-feature modules | Experimental / R8-only | Base `:app` Vault avoids false duplicate-vault errors; dynamic-feature DEX is not protected by the String Vault. |

## Open Security Boundaries

- `FND-SYS-E-01` (High, Architectural): Client-only offline ECDSA license verification can be bypassed if an attacker unpacks the APK, replaces the embedded public key and signing certificate, and re-signs. Mitigating this requires server-backed authorization and live Play Integrity verification.
- `FND-SYS-D-01` (Medium, Architectural): Client-side XOR-split HMAC shares inside `AppShieldRuntimeDefense.java` are obfuscated and recoverable from DEX bytecode.

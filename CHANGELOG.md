# Changelog

All notable changes to AppShield are documented in this file.

## [0.1.0] — Release Candidate (Controlled Release Readiness)

> **Status**: Unreleased / Controlled Release Candidate (`READY WITH DOCUMENTED LIMITATIONS`).

### Added
- **System A (Core Android Orchestrator)**: Ephemeral staging sandbox, source SHA-256 immutability verification, R8 minification/obfuscation integration, environment-variable keystore signing (`apksigner` / `zipalign`), and empirical verification (`CHK-BLD-01`, `CHK-APK-01`, `CHK-SYM-01`, `CHK-SIG-01`, `CHK-ALN-01`, `CHK-STR-01`, `CHK-CMP-01`).
- **System B (AES-256-GCM String Vault)**: Pre-R8 OW2 ASM 9.2 bytecode transformation and runtime AES-256-GCM string decryption (`CHK-VLT-01`) with strict module ownership/exclusion enforcement.
- **System C (C0–C6 Native Hardening)**: Offline NDK/CMake/LLVM toolchain diagnostics (`doctor`), multi-module CMake/ndk-build discovery, pure-Python ELF32/ELF64 parser, symbol visibility & export control (`-fvisibility=hidden`, `--exclude-libs,ALL`, `--version-script`, `-ffile-prefix-map`, `--native-symbols-out`, `CHK-NAT-01`), R8/JNI binding verification (`CHK-JNI-01`), 16 KB static ELF/RELRO/ZIP alignment (`CHK-NAT-16K`), and native integrity manifest (`CHK-NAT-INT`).
- **System D (Runtime Defense)**: Auto-initialized `AppShieldRuntimeInitProvider`, `libappshield_rtd.so` (`dl_iterate_phdr`, `TracerPid`, thread/env scan), and non-destructive `RTD-SIG-01`, `RTD-NAT-01`, `RTD-DBG-01`, `RTD-INS-01` checks (`CHK-RTD-01`).
- **System E (Asymmetric Licensing & Authenticity)**: Offline ECDSA P-256 (`SHA256withECDSA`) keygen/sign/verify (`appshield license`), strict duplicate-key-rejecting JSON parsers, `AppShieldLicenseVerifier` (`RTD-LIC-01`), optional `server_authorization` config interface (disabled by default, no backend deployed), and `CHK-LIC-01` / `CHK-AUTH-01`.
- **System F & G (Adversarial Lab & Remediation)**: Independent `appshield/attack_lab.py` framework, `RTD-NAT-01` `ZipFile` `lib/<abi>/*.so` injection check, and comprehensive audit reports under `docs/`.

### Known Limitations
- Physical ARM64 hardware runtime, 16 KB guest kernel (`ps16k`) runtime, offline `.kt` Gradle compilation (without cached `kotlin-gradle-plugin`), live Frida hooking, JADX audit, backend server authorization, and Google Play Integrity remain unverified or unimplemented.
- Client-only public-key replacement (`FND-SYS-E-01`, `HIGH`) remains possible without external server attestation.

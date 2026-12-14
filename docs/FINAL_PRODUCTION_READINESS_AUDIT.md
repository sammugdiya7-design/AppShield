# AppShield — Final Production Readiness Audit (System G)

**Audit Date**: 2026-12-09  
**Package Version**: `appshield 0.1.0` (`MIT` License, Python `>=3.10`, single runtime dep `pyyaml>=6.0`)  
**Verdict**: **`READY WITH DOCUMENTED LIMITATIONS`**

---

## 1. Systems A–G Status Summary

| System | Scope | Status | Verification Scope |
|---|---|---|---|
| **System A** | R8 Orchestration, Dual-Evidence `CHK-SYM-01`, Safe Sandbox, Offline Verification | Complete | Real offline Gradle/AGP/R8 builds, DEX/mapping inspection |
| **System B** | AES-256-GCM + OW2 ASM 9.2 Pre-R8 String Vault, `CHK-VLT-01` | Conditionally Complete | Real Java/multi-module builds + `Pixel_7` ART `AEADBadTagException` tamper proof; offline `.kt` compile untested |
| **System C (C0–C6)** | Native Discovery, ELF32/64, Symbol Visibility (`CHK-NAT-01`), JNI/R8 (`CHK-JNI-01`), 16 KB Static/ZIP (`CHK-NAT-16K`), Native Integrity (`CHK-NAT-INT`) | Complete Within Scope | Dual-ABI (`arm64-v8a`, `x86_64`) NDK r30/CMake 3.22.1 builds, `llvm-readelf`/`llvm-nm` parity, `Pixel_7` `x86_64` JNI runtime; 16 KB kernel & ARM64 runtime NOT VERIFIED |
| **System D** | Runtime Defense (`libappshield_rtd.so`, `AppShieldRuntimeDefense`, `AppShieldRuntimeInitProvider`, `CHK-RTD-01`) | Complete Within Scope | Live `Pixel_7` `x86_64` startup + re-signed tamper detection; live Frida hooking NOT VERIFIED |
| **System E** | Asymmetric ECDSA P-256 Licensing (`appshield license`), `AppShieldLicenseVerifier`, `CHK-LIC-01`, `CHK-AUTH-01` | Complete Within Scope | Offline keygen/sign/verify + `Pixel_7` `VALID`/`INVALID_SIGNATURE`/`EXPIRED`/`MISSING`/`CERT_MISMATCH`; server auth & Play Integrity NOT IMPLEMENTED |
| **System F** | Independent Adversarial Attack Lab (`appshield/attack_lab.py`) | Complete Within Scope | 18 scenarios evaluated (`6 ATTACK_BLOCKED`, `7 ATTACK_DETECTED`, `2 ATTACK_SUCCESSFUL`, `3 UNSUPPORTED`) |
| **System G** | Security Remediation (`FND-SYS-C6-01`), Clean Windows Install, G5 Compatibility, Packaging & Audit | Complete | Clean venv wheel install, G5 `:app`+`:core_lib` offline build, live `Pixel_7` injected `.so` detection |

---

## 2. Security Findings & Remediation Status

1. **`FND-SYS-E-01` (`HIGH` — Retained, Not Downgraded): Client-Only Public-Key Replacement Bypass**
   - **Evidence**: Verified statically (`F5-BYPASS-PUBKEY-01`) and live on `Pixel_7` (`F5_LIVE_PUBKEY_BYPASS`) by patching `PUBLIC_KEY_B64` in `classes.dex` and re-signing with a forged license -> `LIC_REPORT status="VALID"`.
   - **G1 External Trust Architecture (`NOT IMPLEMENTED`)**:
     - Optional `licensing.server_authorization` schema (`enabled: false` default) defines TLS `endpoint_url`, optional certificate SPKI `pin_sha256`, `timeout_ms`, `offline_grace_seconds`, and `fail_open: false`.
     - **Contract**: Client sends only `license_id`, `package_name`, and runtime cert digest (never APKs, source, mappings, or private keys); server validates revocation/identity and returns an asymmetrically signed attestation token. **Backend deployment & Google Play Integrity integration are NOT IMPLEMENTED and NOT VERIFIED.**
2. **`FND-SYS-C6-01` (`LOW` — Remediated in G2): Unloaded Injected `.so` Detection**
   - **Remediation**: `AppShieldRuntimeDefense.checkLoadedLibraries` now scans `ZipFile(sourceDir)` for `lib/<abi>/*.so` against `EXPECTED_LIBS` and `ALLOWED_UNEXPECTED`.
   - **Live Evidence (`G2_INJECTED_SO_RUN`)**: Injecting `lib/x86_64/libinjected_evil.so` into a validly signed APK triggered `RTD-NAT-01="TAMPER_DETECTED"` and `LIC_REPORT status="MANIFEST_MISMATCH"` on `Pixel_7` in `37 ms`.
3. **`FND-SYS-D-01` (`MEDIUM` — Documented Boundary)**: Client-side XOR-split HMAC shares in DEX remain recoverable; licensing trust moved to offline ECDSA P-256 private keys outside the APK.
4. **`FND-ENV-01` (`INFORMATIONAL`)**: `frida`, `jadx`, non-root clock rollback, physical ARM64 runtime, and 16 KB `ps16k` kernel runtime remain `UNSUPPORTED` / `NOT VERIFIED`.

---

## 3. Clean Windows Installation (G4) & Third-Party Compatibility (G5)

- **G4 Clean Venv Install (`task-9665`)**: Built `appshield-0.1.0-py3-none-any.whl` offline (`uv build --offline`), installed into a fresh venv (`uv pip install --offline`: `appshield==0.1.0`, `pyyaml==6.0.3` in `46 ms`), and verified `appshield --version`, `info`, `doctor`, `license keygen|sign|verify` (`exit=0`), and error handling (`verify missing.apk` -> `exit=1` cleanly without traceback).
- **G5 Multi-Module Third-Party Project (`task-9686` + `task-9694`)**: Built `:app` + `:core_lib` (with `exclude_modules: [":core_lib"]`) offline via the clean-venv `appshield.exe` (`13 Passed, 0 Failed, 1 Informational`, `304,173` bytes APK), and verified live `Pixel_7` execution (`TotalTime=2290ms`, `RTD duration_ms=769`, `TOTAL PSS=17331 KB`, `TOTAL RSS=153272 KB`, `NATIVE_JNI_OK:49`).

---

## 4. Offline & Installation Instructions

```bash
pip install appshield-0.1.0-py3-none-any.whl
appshield doctor --project-dir /path/to/android-project
appshield license keygen --private-out lic_priv.b64 --public-out lic_pub.b64
appshield license sign --private-key lic_priv.b64 --public-key lic_pub.b64 --package-name com.example.app --cert-sha256 <64-hex> --out appshield_license.json
appshield protect -c appshield.yaml --overwrite --mapping-out mapping.txt --native-symbols-out native_syms/
```

---

## 5. Honest Release Limitations

- AppShield is **not** hack-proof or impossible to bypass. Client-side checks can be defeated by determined attackers who patch DEX/native code or replace embedded public keys unless external server attestation is added.
- **Unsupported / Unverified Targets**: Physical ARM64 runtime, 16 KB kernel (`ps16k`) runtime, offline `.kt` Kotlin source compilation (without cached `kotlin-gradle-plugin`), live Frida hooking, JADX audit, Google Play Integrity, iOS, and Windows protection remain **NOT VERIFIED**.

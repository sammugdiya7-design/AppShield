# AppShield System F — Independent Security Audit & Adversarial Test Report

**Audit Date**: 2026-12-08  
**Target Artifact**: `native_jni_sample-release-protected.apk` (dual-ABI `arm64-v8a` + `x86_64`, Systems A + C3–C6 + D + E enabled; real offline Gradle 8.2 / AGP 8.2.2 / NDK r30 build)  
**Verdict**: **`SECURITY VALIDATION PASSED WITH CONDITIONS`**

---

## 1. Executive Summary

System F independently challenged AppShield's Android protections using external inspection tools (`llvm-readelf`, `llvm-nm`, `dexdump`, `apksigner`, `zipalign`), disposable attack workspaces (`appshield/attack_lab.py`), and live `Pixel_7` (`x86_64`, Android API 37) emulator execution.

- **Total Attack Scenarios Evaluated**: `18` (`12` static/artifact scenarios in `attack_lab.py` + `6` live `Pixel_7` emulator runtime scenarios; `4` external/environment scenarios honestly marked `UNSUPPORTED`).
- **Outcomes**:
  - `ATTACK_BLOCKED`: `6` (including clean baseline `F7_CLEAN_BASELINE` + static DEX/ELF/16 KB/resource checks)
  - `ATTACK_DETECTED`: `7` (`F2-SIG-01`, `F5-LIC-DUP-01`, `F5-LIC-PKG-01`, plus live emulator `F5_PAY_TAMPER`, `F5_EXPIRED`, `F5_MISSING`, `F5_RESIGN_CERT`)
  - `ATTACK_SUCCESSFUL`: `2` (`F5-BYPASS-PUBKEY-01` static + `F5_LIVE_PUBKEY_BYPASS` live on `Pixel_7` — confirming the known client-only public-key replacement boundary)
  - `UNSUPPORTED`: `3` (`F4-FRIDA-01`, `F4-JADX-01`, `F6-EMU-16K-01`; plus non-root clock rollback `F4-CLK-01` on PlayStore `uid=2000` shell)
  - `TEST_ERROR`: `0`, `INCONCLUSIVE`: `0`

---

## 2. Independent Environment Capabilities

| Tool / Capability | Status | Path / Notes |
|---|---|---|
| `llvm-readelf` & `llvm-nm` | Available | NDK r30 (`30.0.16248370`) |
| `dexdump`, `apksigner`, `zipalign` | Available | Android SDK Build-Tools `36.0.0` |
| `adb` + `Pixel_7` AVD | Available | `x86_64`, Android API 37 (4 KB page-size, non-root `uid=2000`) |
| `frida` / `frida-server` | **Absent** | Marked `UNSUPPORTED` |
| `jadx` / `apktool` | **Absent** | Marked `UNSUPPORTED` |
| 16 KB `ps16k` `system.img` | **Absent** | `PS16K_HAS_SYSTEM_IMG=False` — marked `UNSUPPORTED` |
| Physical ARM64 device | **Absent** | ARM64 runtime `NOT VERIFIED` |

---

## 3. Complete Attack Matrix & Observed Evidence

| ID | Mode | Outcome | Observed Evidence |
|---|---|---|---|
| `F2-STR-01` | `STATIC` | `ATTACK_BLOCKED` | Scanned 1 DEX (`18,948` bytes); `markers_found=[]` |
| `F2-OBF-01` | `STATIC` | `ATTACK_BLOCKED` | `dexdump` reported `10` classes; `mapping.txt` has `10` class entries |
| `F2-RES-01` | `STATIC` | `ATTACK_BLOCKED` | `14` APK ZIP entries inspected; `private_key_files=[]` |
| `F2-SIG-01` | `ARTIFACT` | `ATTACK_DETECTED` | `apksigner verify` returned `exit=1` on mutated `classes.dex` |
| `F3-ELF-01` | `STATIC` | `ATTACK_BLOCKED` | `llvm-nm -D` & `llvm-readelf -S` on `4` `.so` (`arm64-v8a`, `x86_64`): `internal_leaks=[]`, `debug_sections=[]` |
| `F6-ELF-16K-01` | `STATIC` | `ATTACK_BLOCKED` | `llvm-readelf -l` on `4` `.so`: `align_failures=[]` (all `PT_LOAD` >= `0x4000`) |
| `F5-LIC-DUP-01` | `ARTIFACT` | `ATTACK_DETECTED` | Duplicate JSON key rejected (`status=MALFORMED`) |
| `F5-LIC-PKG-01` | `ARTIFACT` | `ATTACK_DETECTED` | Cloned package name rejected (`status=PACKAGE_MISMATCH`) |
| `F5-BYPASS-PUBKEY-01` | `ARTIFACT` | `ATTACK_SUCCESSFUL` | Replacing embedded ECDSA public key + signing forged license yielded `VALID` |
| `F7_CLEAN_BASELINE` | `EMULATOR_RUNTIME` | `ATTACK_BLOCKED` (Clean Pass) | `Pixel_7`: `LIC_REPORT status="VALID"`, `RTD_REPORT overall_status="VERIFIED"` (`duration_ms=78`), `TotalTime=1194ms`, `TOTAL PSS=17540 KB`, `TOTAL RSS=152280 KB`, `NATIVE_JNI_OK:49` |
| `F5_PAY_TAMPER` | `EMULATOR_RUNTIME` | `ATTACK_DETECTED` | `Pixel_7`: `LIC_REPORT status="INVALID_SIGNATURE"`, `features_granted=[]`, `RTD-LIC-01="TAMPER_DETECTED"` (`duration_ms=20`) |
| `F5_EXPIRED` | `EMULATOR_RUNTIME` | `ATTACK_DETECTED` | `Pixel_7`: `LIC_REPORT status="EXPIRED"`, `features_granted=[]`, `RTD-LIC-01="SUSPICIOUS"` (`duration_ms=57`) |
| `F5_MISSING` | `EMULATOR_RUNTIME` | `ATTACK_DETECTED` | `Pixel_7`: `LIC_REPORT status="MISSING"`, `features_granted=[]`, `RTD-LIC-01="SUSPICIOUS"` (`duration_ms=39`) |
| `F5_RESIGN_CERT` | `EMULATOR_RUNTIME` | `ATTACK_DETECTED` | `Pixel_7`: `LIC_REPORT status="CERT_MISMATCH"`, `RTD-SIG-01="TAMPER_DETECTED"`, `RTD-LIC-01="TAMPER_DETECTED"` (`duration_ms=37`) |
| `F5_LIVE_PUBKEY_BYPASS` | `EMULATOR_RUNTIME` | `ATTACK_SUCCESSFUL` | `Pixel_7`: Patched `PUBLIC_KEY_B64` in `classes.dex` + fixed DEX SHA-1/Adler-32 + forged license -> `LIC_REPORT status="VALID"`, `features_granted=["runtime_defense","native_protection","forged_pro"]` (`duration_ms=59`) |
| `F4-FRIDA-01` | `UNAVAILABLE` | `UNSUPPORTED` | `frida` / `frida-server` not installed |
| `F4-JADX-01` | `UNAVAILABLE` | `UNSUPPORTED` | `jadx` not installed |
| `F6-EMU-16K-01` | `UNAVAILABLE` | `UNSUPPORTED` | `ps16k` `system.img` absent |

---

## 4. Security Findings & Remediation Status

1. **`FND-SYS-E-01` (`HIGH`) — Client-Only Public-Key & Certificate Replacement Bypass**
   - **Affected System**: System E (`AppShieldLicenseVerifier`) & System D (`AppShieldRuntimeDefense`).
   - **Reproduction**: Unpack APK, patch `PUBLIC_KEY_B64` in `classes.dex` (recomputing DEX SHA-1 and Adler-32), replace `appshield_license.json` with a license signed by the attacker's ECDSA P-256 key, `zipalign`, and sign.
   - **Actual Evidence**: Observed `LIC_REPORT status="VALID"` with `"forged_pro"` on live `Pixel_7` (`x86_64`, API 37).
   - **Remediation**: Enable external server-side attestation (`licensing.server_authorization`) and Google Play Integrity API verification for high-value apps. **Not remediable purely client-side** (`remediation_implemented=False`, architectural boundary documented).

2. **`FND-SYS-D-01` (`MEDIUM`) — Client-Side XOR-Split HMAC Shares in DEX**
   - **Affected System**: System D (`AppShieldRuntimeDefense`).
   - **Impact**: Symmetric HMAC shares inside DEX can be recovered by static/dynamic analysis.
   - **Remediation**: System E replaced symmetric licensing trust with asymmetric ECDSA P-256 (private key never in APK); System D shares remain client-side integrity hints only.

3. **`FND-SYS-C6-01` (`LOW`) — Unloaded Extra `.so` Files Not Seen by `dl_iterate_phdr`**
   - **Affected System**: System C6 / System D runtime native scan.
   - **Impact**: Static `CHK-NAT-INT` detects unexpected `.so` entries in the APK, while runtime `dl_iterate_phdr` only inspects libraries actually loaded into process memory.

4. **`FND-ENV-01` (`INFORMATIONAL`) — Unsupported Host Tools & Hardware**
   - Live Frida hooking, interactive JADX decompilation, non-root device clock rollback, physical ARM64 runtime, and 16 KB kernel runtime remain `NOT VERIFIED` in this environment.

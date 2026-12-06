# AppShield Architecture & Technical Design

This document details the system architecture, security invariants, component boundaries, and threat model considerations of AppShield.

---

## 1. System Overview & Orchestration Model

AppShield uses an **Orchestrator Architecture** rather than an in-house custom bytecode or binary obfuscator.

```
┌────────────────────────────────────────────────────────┐
│                   AppShield CLI                        │
│          (appshield protect / verify / doctor)         │
└───────────────────────────┬────────────────────────────┘
                            │
              ┌─────────────▼─────────────┐
              │      PlatformAdapter      │
              │  (AndroidPipelineAdapter) │
              └─────────────┬─────────────┘
                            │
      ┌─────────────────────┼─────────────────────┐
      │                     │                     │
┌─────▼──────────┐   ┌──────▼─────────┐    ┌──────▼────────────┐
│ SandboxManager │   │  GradleRunner  │    │ VerificationEngine│
│  (Staging &    │   │  (AGP & R8     │    │  (7 Objective     │
│  Immutability) │   │  Execution)    │    │  Checks)          │
└────────────────┘   └────────────────┘    └───────────────────┘
```

### Rationale:
- **Stability**: Writing a proprietary DEX, Mach-O, or PE compiler backend is highly error-prone and frequently introduces subtle semantic bugs, runtime crashes, and verification errors.
- **Compatibility**: Official toolchains (Google R8 via AGP, Xcode CLI, Obfuscar) are maintained, tested against OS changes, and guaranteed to produce valid bytecode.
- **Orchestration Role**: AppShield automates the lifecycle: safe workspace staging, rule injection, build isolation, credential-masked signing, objective decompiler verification, and honest reporting.

---

## 2. Platform Adapter Architecture

All platform-specific build and protection logic adheres to the abstract interface defined in `appshield/adapters/base.py`:

- **`PlatformAdapter` Contract**:
  - `platform_name()`: Returns platform identifier (`android`, `ios`, `windows`).
  - `check_prerequisites()`: Queries host environment for required SDKs and CLI binaries.
  - `stage_and_protect()`: Executes the complete end-to-end staging, transformation, build, and verification workflow.
  - `sign_if_configured()`: Performs local alignment and signing if explicitly authorized.

- **`AndroidPipelineAdapter` Implementation**:
  - Validates project type: strictly requires an Android Gradle project (single- or multi-module, Groovy `build.gradle` or Kotlin `build.gradle.kts`) with `minifyEnabled true` / `isMinifyEnabled = true`, valid ProGuard/R8 rules without `-dontobfuscate`, and release APK Gradle tasks (rejecting `bundle*`/`.aab` or `debug` tasks).
  - Extracts `AndroidManifest.xml` entry-point components dynamically across arbitrary package names and custom module directories (e.g., `app`, `mobile`, `root`).
  - Explicitly rejects standalone precompiled APK inputs in v1 MVP.
  - Injects AppShield-specific rules into temporary staging copies without altering developer source files.
  - Validates `signing` paths, password environment variables, and production confirmation flags before starting Gradle builds.
  - Enforces release acceptance gates and `VerificationConfig` constraints before exporting any artifacts.

---

## 3. Ephemeral Staging & Source Tree Immutability

AppShield treats developer repositories as strictly read-only inputs.

```
Developer Source Project (Read-Only)
        │
        ├─► [Pre-Run SHA-256 Manifest Calculation]
        │
        ▼ (Copy files with sensitive exclusions)
Ephemeral Staging Sandbox (%TEMP%/appshield_staging/build_<uuid>)
        │
        ├─► [R8 Rules Injected into Staged proguard-rules.pro]
        ├─► [Gradle assembleRelease Executed]
        ├─► [Output APK Extracted to Temporary Location]
        │
        ▼ (Safe Directory Cleanup)
Developer Source Project (Verified Unchanged)
        │
        └─► [Post-Run SHA-256 Manifest Verification: Must match bit-for-bit]
```

### Staging Security Guarantees:
1. **Cryptographic Immutability**: All tracked files in the source tree are hashed before execution. A post-execution hash comparison guarantees zero in-place additions, modifications, or deletions (`SourceImmutabilityError` is raised on any variance).
2. **Sensitive File Exclusions**: Sensitive items (`*.jks`, `*.keystore`, `local.properties`, `*.env*`, `google-services.json`, `.git/**`) are excluded from staging copies to prevent accidental inclusion in compiled artifacts.
3. **Immutability Invariant**: While excluded from staging copies, sensitive credential files are **strictly included in source immutability manifests** to verify they were not tampered with.

---

## 4. Architectural Boundary: Filesystem Staging vs. OS Sandboxing

> [!IMPORTANT]
> AppShield's staging workspace is a **filesystem copy isolation mechanism, NOT an operating-system kernel process sandbox**.

- **Filesystem Isolation**: Ephemeral directories isolate build transformations and prevent polluting the developer's source tree.
- **Process Privilege Reality**: Subprocesses spawned during a build (`gradle.BAT`, `java.exe`, R8, `apksigner`) run with the **standard OS user credentials of the developer**. They are not restricted by Linux seccomp/cgroups, macOS seatbelt, or Windows AppContainers.
- **Untrusted Code Risk**: Gradle build scripts (`build.gradle`, plugins) execute arbitrary Groovy/Kotlin JVM bytecode.
- **Build Policy**: In v1, AppShield must only be executed against trusted developer projects or controlled disposable test fixtures. Untrusted external projects require future VM/container isolation.

---

## 5. Network Dependency Policy & Gradle Offline Mode

1. **Air-Gapped Default**: By default, `appshield protect` enforces `offline = true` (passing `--offline` to Gradle). Builds rely strictly on locally cached dependencies in `~/.gradle/caches/`.
2. **Authorized Dependency Warm-Up**: Passing `--allow-network-dependencies` allows a single authorized build to resolve and cache missing dependencies from Google Maven and Maven Central. Subsequent builds remain offline.
3. **Honest Isolation Disclaimer**: Gradle `--offline` mode is a **build-tool switch, not operating-system network isolation**. It instructs Gradle not to query remote repositories; it does not block raw network sockets if arbitrary JVM code within a build script attempts a socket connection.

---

## 6. APK Signing & Credential Safety Boundaries

AppShield enforces strict credential protection rules:

```
[Developer Environment] ──► $env:APPSHIELD_KS_PASS = "secret"
                                      │
                                      ▼ (Passed by name, NOT value)
[apksigner CLI Execution] ──► apksigner sign --ks-pass env:APPSHIELD_KS_PASS ...
                                      │
                                      ▼ (Read directly from process memory)
[Signed Output APK] ────────► Password never appears in CLI flags, logs, or reports
```

1. **Credential Masking & Process Isolation**: Keystore and key passwords are referenced exclusively via environment variable names (`apksigner --ks-pass env:<VAR>`, `keytool -storepass:env` / `-keypass:env`). Signing subprocesses (`keytool`, `zipalign`, `apksigner`) execute with sanitized `build_safe_env()` environments containing only the specifically required credentials rather than inheriting unrelated secrets or mutating parent `os.environ`.
2. **Pre-Build Validation & Production Gate**: Release signing is disabled by default. Enabling `signing.enabled: true` validates keystore existence, `key_alias`, configured password env vars, and `--allow-production-signing` (when `is_production: true`) before Gradle runs.
3. **Correct Order of Operations**:
   - 1. Build release APK (unsigned).
   - 2. Page-align unsigned APK using `zipalign -p -f 4`.
   - 3. Sign aligned APK using `apksigner sign`.
   - 4. Verify signature using `apksigner verify --verbose`.
   - 5. Confirm alignment on final signed APK using `zipalign -c -v 4` without modifying the signed file.
   - *Invariant*: An APK is never modified after signing.
4. **OS Environment Scope Disclaimer**: Process-local environment variables prevent command-line and process listing exposure (`Get-Process`, Task Manager). However, environment blocks of active processes remain inspectable by same-user or privileged debuggers on the local operating system.

---

## 7. R8 Obfuscation Mapping Protection

The ProGuard/R8 `mapping.txt` file is the translation key that maps obfuscated identifiers back to original class and method names.

1. **Public Output Exclusion**: The mapping file is **never copied to public release directories** (`dist/protected/`) by default and is never committed to Git (`.gitignore` explicitly excludes `**/mapping.txt`).
2. **Designated Private Retention**: When `--mapping-out <path>` is provided, AppShield securely writes the mapping file to a private developer location outside the repository (e.g. `~/.appshield/mappings/`).
3. **Deobfuscation Leak Prevention**: Audit reports (`audit_report.json`) calculate aggregate renaming statistics without including raw symbol maps or dictionary pairs.

---

## 8. Verification Engine & Objective Reporting

Post-protection verification replaces subjective marketing scores with empirical static audits:

| Check ID | Verification Dimension | Evidentiary Level | What It Proves | What It Does NOT Prove |
|:---|:---|:---:|:---|:---|
| **CHK-BLD-01** | Actual Build Completion | `VERIFIED` | Toolchain executed and exited with return code 0. | Does not prove the resulting binary is bug-free or secure. |
| **CHK-APK-01** | APK Structure & DEX Validity | `VERIFIED` | Archive format and Dalvik bytecode header/tables are valid. | Does not prove application runs correctly on a device. |
| **CHK-SYM-01** | Dual-Evidence Symbol Renaming | `VERIFIED` | Cross-verifies R8 `mapping.txt` renamed classes and `AndroidManifest.xml` entry points against DEX bytecode (failing if 0 classes renamed / `-dontobfuscate`). | Does not prove the app is impossible to reverse-engineer. |
| **CHK-SIG-01** | Cryptographic Signature Integrity | `VERIFIED` | APK is validly signed under v2/v3 signature schemes. | Does not prove application code is safe or malicious-free. |
| **CHK-ALN-01** | 4-Byte ZIP Page Alignment | `VERIFIED` | All archive entries align to 4-byte boundaries for mmap. | Does not prove application runtime stability. |
| **CHK-STR-01** | String Constant Pool Scan | `HEURISTIC` | Scans string constants for credentials/tokens with redaction. | Cannot guarantee that no obfuscated or dynamic secrets exist. |
| **CHK-CMP-01** | Informational Structural Inspection | `INFORMATIONAL` | Static Dalvik 035–040 header and table boundary compliance. | Does NOT prove runtime execution without live device testing. |
| **CHK-VLT-01** | System B Vault & Target Policy Verification *(Optional / System B)* | `VERIFIED` (Vault) / `UNSUPPORTED` (Preflight Only) | Verifies `data_protection` configuration invariants, complete module dependency coverage, diagnostic redaction (allowing safe structural tokens while blocking unredacted target free-text), R8-mapped/unmapped Vault presence + `invoke-static`/`AES/GCM/NoPadding` evidence in DEX, and 0 Dalvik `const-string`, >=4-byte fragment, or `non_structural_raw_bytes` leaks across all `classes*.dex`. | Does NOT replace live Android ART device execution when run statically offline, nor prevent dynamic heap inspection on rooted/debugged devices; refuses vacuous `PASS` when target evidence is empty/missing. |

### System B String & Constant Vault Architecture *(Part 1 + Part 2 Real Android Validation Complete)*:
1. **Preflight & Ownership Model**: `appshield/data_protection.py` resolves Gradle `include(...)` / Version Catalog `[plugins]` / `projectDir` overrides / explicit `project(":...")` dependency graphs and strictly separates `android_platform`, `external_maven_dependency` (skipped by default), `generated`, and app modules (`app_owned`, `app_library`, `app_jvm`, `dynamic_feature`). `all_app_classes` conflicts with explicit include filters are rejected by `validate_data_protection_config()`.
2. **Pre-R8 ASM 9.2 + AES-256-GCM Engine**: `appshield/vault_engine.py` compiles bundled Java sources offline (`VaultRuntimeTemplate.java` targeting `--release 8 -g:none`; core engine & AGP registrar targeting `--release 17` against cached ASM 9.2 & AGP 8.2.2 JARs). Inside the staging sandbox, AGP `ScopedArtifacts.Scope.ALL`/`PROJECT` invokes `AppShieldTransformTask` on `com.android.application` variants, transforming `LDC`, `ConstantValue` (`<clinit>`), constructors, lambdas, and `makeConcatWithConstants` (`concat_mode: desugar`) while preserving reflection targets (`Class.forName`, `getField`/`getDeclaredField`, and `getMethod`/`getDeclaredMethod` including `ANEWARRAY` varargs), runtime annotations, `@kotlin.Metadata`, `@SerializedName`, and `R.*`.
3. **Cryptographic Design & Fail-Closed Ledger**: Per-build CSPRNG 256-bit master key split into XOR shares (`s0`, `s1`), 16B CSPRNG salt (`sb`), 96-bit unique CSPRNG nonces, SHA-256 key derivation (`K_i`), standard `AES/GCM/NoPadding` (128-bit tag) bound to binary AAD (`DOMAIN || salt || BE32(id) || entryTag`), `long[]`-chunked tables preventing 64 KB `<clinit>` overflow, and terse `IllegalStateException` (`getMessage() == null`) on tamper or payload truncation. Only strictly redacted counts/fingerprints persist in `audit_report.json` and `ProtectionResult.metadata`.
4. **Part 2 & Closure Audit Findings**: Offline Gradle 8.2 / AGP 8.2.2 / R8 8.2.47 builds and live Android API 37 (`Pixel_7` x86_64) ART validation succeeded across Groovy DSL (`sample_android_gradle_project` Java), Kotlin DSL (`unrelated_android_gradle_project` `:mobile` configuring Java sources), and multi-module (`:app` + `:core_lib` + `:shared_jvm` + external `vendor_stub.jar`) projects with 0 target leaks, passing all 18 runtime assertions on ART. Module ownership (`excluded_module_dirs`, `class_to_module`, longest-prefix `package_to_module`) enforces explicit `exclude_modules` boundaries even under `all_app_classes` with package-prefix overlap (`:core_lib` untransformed, reported via ledger `excluded_modules`/`skipped_modules`/`transformed_modules`/`uncovered_modules`, and rejected by `CHK-VLT-01` partial coverage). Live ART tamper tests confirmed bit-flips in DEX offset `4696` (shifting `entry1_off` `448 -> 449` within bounds) and direct Entry 0 ciphertext offset `5120` both reach Conscrypt `OpenSSLAeadCipher` / `AES/GCM/NoPadding`, throwing `AEADBadTagException` -> `IllegalStateException(null)` -> `ExceptionInInitializerError` with zero plaintext leakage, whereas out-of-bounds header length corruption (`offset 4703`) fails earlier at Vault structural validation (`IllegalStateException(null)` with `getCause() == null`). **Verified Boundaries**: offline cache lacks `kotlin-gradle-plugin` (Kotlin DSL `.kts` builds of Java sources compiled; offline `.kt` Gradle compilation is untested), standalone `com.android.library` plugin marker POM is uncached (`apply plugin: 'com.android.library'` with root `buildscript` works offline), physical ARM64 hardware is untested, and numeric constants / `assets/` encryption / anti-hook defenses remain deferred.

### Strict Status Separation & Configuration Enforcement:
- **`build_succeeded` / `is_symbol_verified` / `is_vault_protected` / `is_verified_protected` / `protection_tier`**: Reports and CLI explicitly separate build completion (`CHK-BLD-01`), dual-evidence R8 renaming (`CHK-SYM-01`), System B Vault verification (`is_vault_protected`, `vault_verification_status`: `DISABLED` | `VERIFIED` | `MISSING_EVIDENCE` | `PARTIAL_COVERAGE` | `FAILED` | `INCONCLUSIVE`), and `protection_tier` (`R8_AND_VAULT_PROTECTED` | `R8_SYMBOL_ONLY` | `UNVERIFIED`). Ordinary `data_protection.enabled: false` baseline builds NEVER claim Vault protection; when `data_protection.enabled: true`, `CHK-VLT-01` (`PASS`/`VERIFIED`) is mandatory—missing Vault evidence, partial coverage (even with `fail_on_partial_coverage: false`), disabled verification, or `fail_on_check_failure: false` NEVER yields `is_verified_protected=True` or `is_vault_protected=True` and is always `REJECTED` (`exit 1`).
- **Mapping Consistency & Build Provenance**: `CHK-SYM-01` binds R8 `mapping.txt` to the current protection run (`mapping_sha256` and post-`build_started_at` timestamp), rejects unreadable/malformed mappings cleanly, and fails stale, single-coincidental-match, or different-build mappings via bidirectional DEX descriptor corroboration while accommodating legitimate R8 dead-code elimination and kept classes.
- **Anti-Bypass & `fail_on_check_failure` Contract**: `evaluate_verification_policy` ensures mandatory core check failures or `SKIPPED` states ALWAYS return exit `1` (`REJECTED`) across both `protect` and `verify`. Setting `fail_on_check_failure: false` only lets non-mandatory check failures exit `0` (`UNVERIFIED`), and never exports an unverified APK.
- **`is_installation_ready`**: Set to `False` for unsigned APKs, honestly reflecting that the Android OS Package Manager rejects unsigned packages upon installation.

---

## 9. Failure, Source Integrity, and Simulation Barriers

1. **Simulation Barrier**: Simulated or mocked adapters used during unit tests are strictly prohibited from exporting artifacts to production release paths (`dist/protected/`).
2. **Pre-Export Source Integrity Check & Failure Preservation**: `AndroidPipelineAdapter.stage_and_protect()` verifies original source tree SHA-256 integrity BEFORE writing audit reports, retained mappings, or protected APKs, and also checks source integrity on failed/exception paths. `SandboxManager.__exit__` always preserves the original operation exception while surfacing any concurrent integrity violation via `integrity_violation`, warnings, and exception notes.
3. **Structured Error Handling**: CLI commands (`protect`, `verify`, `doctor`, `info`) catch adapter, Gradle, signing, DEX, mapping, sandbox, overwrite, immutability, IO, and config errors cleanly, distinguishing operational failures (`exit 1`) from verification outcomes without raw tracebacks.
4. **Atomic Rollback**: If compilation, R8 execution, or signing fails, temporary staging workspaces are automatically purged, preventing partial or corrupted artifacts from reaching release destinations.
5. **Overwrite Safeguards**: Output artifacts, standalone audit reports, and private mapping files are protected by `OverwriteError`. They will not overwrite existing files without explicit authorization (`--overwrite`).

---

## 10. System C Architecture & Foundations *(C0–C4 Implemented Within Verified Scope; C5–C6 Pending)*

> [!NOTE]
> System C extends AppShield beyond System A (R8/APK orchestration & verification) and System B (pre-R8 AES-256-GCM ASM bytecode string Vault) into C/C++ native code, `.so` ELF shared libraries, and JNI boundaries. **C1–C4 (offline discovery, toolchain diagnostics, defensive ELF32/ELF64 parser, C3 symbol visibility/export control, `--native-symbols-out`, `CHK-NAT-01`, and C4 JNI discovery/R8 compatibility/`CHK-JNI-01`) are implemented and verified on `native_jni_sample` (`arm64-v8a` + `x86_64` build/ELF + `Pixel_7` `x86_64` ART); C5–C6 (16 KB full compliance and runtime self-integrity) remain pending.**

### 10.1 Installed Environment Reality *(Offline Audit + Provisioned NDK Baseline)*
- **Present Locally**: Temurin OpenJDK `17.0.21+9`, Gradle `8.2`, cached AGP `8.2.2`, Android SDK (`platforms;android-34`, `android-36`, `android-36.1`), Build-Tools `34.0.0` & `36.0.0`, `platform-tools` `37.0.1`, Emulator `37.2.13` with `Pixel_7` AVD (`x86_64` Android `37.0` API 37), plus provisioned **NDK r30 (`30.0.16248370`)** (`clang 21.0.0`, `ld.lld`, `llvm-readelf`, `llvm-objdump`, `llvm-nm`, `llvm-strip`, `ndk-build`) and **CMake `3.22.1`** (`ninja 1.10.2`).
- **Absent Locally**: ARM64 emulator system images / attached physical ARM64 devices and 16 KB guest kernel images (`google_apis_playstore_ps16k`).
- **16 KB Compatibility Boundary**: NDK r30 emits `PT_LOAD` `p_align = 16384`, while AGP `8.2.2` / Build-Tools `34.0.0` `zipalign -p 4` only enforces 4 KB ZIP alignment and `PT_GNU_RELRO` ends at 4 KB (`0x5000`); AGP `8.5.1+` + 16 KB runtime testing are still required before claiming 16 KB compliance.

### 10.2 System C Components (C1–C4 Implemented; C5–C6 Pending)
1. **C1 — Native Discovery, Toolchain Diagnostics & ELF Foundations *(Implemented)***: `NativeProtectionConfig`, `native_toolchain.py` + `doctor.py`, `native_discovery.py` (including deterministic `find_library`/`set` resolution), and defensive `elf.py`.
2. **C2 — Native Build & Runtime Validation *(Verified Within Scope)***: Verified offline AGP `8.2.2` / Gradle `8.2` + NDK r30 (`30.0.16248370`) + CMake `3.22.1` builds on `native_jni_sample`, dual-ABI (`arm64-v8a` + `x86_64`) ELF parity vs `llvm-readelf`/`llvm-nm`, and live `Pixel_7` `x86_64` API 37 JNI execution.
3. **C3 — Native Symbol Visibility & Export Control *(Implemented & Verified)***: `appshield/native_protection.py` injects `-fvisibility=hidden`, `-fvisibility-inlines-hidden`, `-ffile-prefix-map`, `-Wl,--exclude-libs,ALL`, and `--version-script` via AGP `androidComponents.finalizeDsl` + `CMAKE_PROJECT_INCLUDE` on included modules only; retains unstripped private `.so`s via `--native-symbols-out` outside `dist/`; and enforces `CHK-NAT-01` (verifying internal `.symtab` symbols are absent from `.dynsym`, JNI exports survive, and debug sections are stripped). **Security Boundary**: C3 restricts `.dynsym` exports and strips debug metadata—it does NOT provide anti-Frida, anti-debugging, anti-tampering, `.rodata` string encryption, or control-flow obfuscation.
4. **C4 — JNI Protection & Compatibility *(Implemented & Verified)***: `appshield/jni_protection.py` + `appshield/dex.py` (`proto_ids` descriptor extraction) correlate Java `native` / Kotlin `external fun` declarations (including overloaded, escaped `_1`/`_00024`, nested `$` inner classes, multi-package/multi-module, and `System.loadLibrary`), C/C++ static `Java_*` exports, `JNI_OnLoad`/`JNI_OnUnload`, and `FindClass` + `JNINativeMethod` + `RegisterNatives` records; stage targeted R8 keep rules (`appshield_jni_keep.pro`) via `finalizeDsl` without disabling R8; and enforce `CHK-JNI-01` (verifying compiled DEX `ACC_NATIVE` descriptors, R8 `mapping.txt` preservation, static `.dynsym` exports, dynamic `RegisterNatives` signatures + `JNI_OnLoad`, and `System.loadLibrary` targets across all ABIs). **Limitations**: Arbitrary macro/computed C++ `FindClass`/`RegisterNatives` and `dlsym` patterns are flagged as incomplete coverage (`fail_on_unsupported_jni`), never claimed as complete; physical ARM64 runtime remains untested.
5. **C5–C6 *(Pending)***: 16 KB ELF + RELRO + AGP 8.5.1+ ZIP compliance and future optional native runtime self-integrity checks remain unimplemented.

# Roadmap: AppShield

## Overview

AppShield is developed across 7 modular phases, transitioning from deep domain and competitive intelligence to a robust cross-platform CLI architecture, followed by platform-specific engine implementations (Android, iOS, Windows), rigorous automated verification, and open-source portfolio release.

## Phases

- [x] **Phase 1: Domain Research, Engines, Licenses & Platform Limitations** - In-depth research of existing tools, competitive landscape, licensing boundaries, and OS constraints.
- [x] **Phase 2: Specifications, Threat Model, System Architecture & Acceptance Criteria** - Formalize data contracts, threat boundaries, pipeline plugins, and verification matrices.
- [x] **Phase 3: Core Python CLI Foundation, Workspace Isolation & Test Harness** - Scaffold CLI commands (`protect`, `verify`, `doctor`), ephemeral sandboxing, and unit test suite.
- [x] **Phase 4: Android Protection Pipeline & Verification Engine** - Integrate Android toolchains (R8/ProGuard/APK hardening), signing workflows, and automated verification; subsequently hardened in Phase A for general Android Gradle projects.
- [ ] **Phase 5: iOS Protection Engine & Mach-O Sanitization** - Add macOS/Xcode toolchain support, symbol stripping, and codesign validation.
- [ ] **Phase 6: Windows Protection Engine & AV Safety** - Add Windows .NET/PE protection orchestration and AV heuristic risk reporting.
- [ ] **Phase 7: Portfolio Polish, Documentation & GitHub Release** - Finalize documentation, reproducible test fixture showcase, CI/CD workflows, and release packaging.

---

## Phase Details

### Phase 1: Domain Research, Engines, Licenses & Platform Limitations
**Goal**: Identify existing, battle-tested protection engines for Android/iOS/Windows, map out licensing obligations, audit competitor feature sets, establish platform limitations, and institutionalize permanent project governance rules.  
**Depends on**: Nothing (Initial Phase)  
**Requirements**: Research foundation for all requirements, GOV-02  
**Success Criteria**:
  1. Complete competitive matrix comparing open-source and commercial protection tools (Guardsquare, Promon, Obfuscapk, Obfuscar, Swift-Shield, R8/ProGuard).
  2. Identified compatible, permissively orchestratable engines per platform and established subprocess boundary license compatibility.
  3. Formulated honest security doctrine defining the boundaries between raising reverse-engineering work factors vs. impossible "unbreakable" claims.
  4. Platform limitations documented for Android (signing v2/v3, AAB vs APK), iOS (App Store guidelines, Mach-O integrity, codesign), and Windows (Authenticode, AV heuristics).
  5. Established root-level `MEMORY.md` recording vision, non-goals, architecture, limitations, and operational invariants.
  6. Phase 1 closure verified via the mandatory 10-step full review process.  
**Plans**: 1 plan (01-01: Research synthesis, architecture proposal, and governance foundation)

Plans:
- [x] 01-01: Domain research synthesis, license audit, competitor comparison, technical feasibility documentation, and root MEMORY.md initialization.

---

### Phase 2: Specifications, Threat Model, Architecture & Acceptance Criteria
**Goal**: Produce the system architecture blueprint, minimal plugin API design, configuration schema, objective verification report schema, and Android R8 MVP workflow without writing implementation code.  
**Depends on**: Phase 1  
**Requirements**: CLI-01, CLI-02, ISO-01, ISO-02, ISO-03, SEC-01, GOV-02, GOV-03, GOV-04  
**Success Criteria**:
  1. Minimal component architecture: CLI Dispatcher, Sandbox Manager, PlatformAdapter, and VerificationEngine specified without unnecessary abstractions.
  2. Strict configuration schema specified for `appshield.yaml` and `.appshield.json`.
  3. Objective empirical verification report schema (`audit_report.json`) defined, explicitly banning opaque composite "resistance scores".
  4. Real, reproducible Android R8 MVP protection workflow mapped out (unbundling, keep-rules, R8 invocation, zipalign, and credential-safe apksigner).
  5. Source preservation, isolated output directory, credential safety, and atomic failure recovery protocols documented.
  6. Disposable sample test fixture specification defined (`mini_app.apk`).  
**Plans**: 1 plan (02-01: Specifications, Schemas, and Architecture Contracts)

Plans:
- [x] 02-01: Architecture contracts, configuration schema, verification report schema, and Android R8 MVP specifications.

---

### Phase 3: Core Python CLI Foundation, Workspace Isolation & Test Harness
**Goal**: Build the extensible Python CLI framework, isolated workspace staging manager, disposable Android Gradle test fixture, and automated testing foundation.  
**Depends on**: Phase 2  
**Requirements**: CLI-01, CLI-02, CLI-03, ISO-01, ISO-02, ISO-03, GOV-01, GOV-02, GOV-04  
**Success Criteria**:
  1. Running `appshield --help`, `appshield doctor`, and `appshield info` succeeds across Windows, macOS, and Linux.
  2. Workspace isolation verified: staging directories created in ephemeral temp paths with sensitive file exclusions from staging copy (`.git`, `build`, `*.jks`, `local.properties`); original source files strictly read-only and verified bit-for-bit identical via SHA-256 manifests (including sensitive files); clear architectural distinction maintained between filesystem staging scratchpads and OS process sandboxing.
  3. Clean separation of artifacts: protected outputs written strictly to distinct output folder; existing outputs never overwritten without explicit flag.
  4. Disposable Android Gradle project fixture (`tests/fixtures/sample_android_gradle_project/`) constructed for safe, repeatable testing (untrusted developer builds require future consent & containerization controls).
  5. Complete unit test harness passing with >85% code coverage for core orchestration.  
**Plans**: 3 plans (03-01: CLI shell & config parser, 03-02: Isolated workspace sandbox manager & source immutability guard, 03-03: Disposable Android Gradle test fixture & test harness)

Plans:
- [x] 03-01: CLI scaffolding, subcommand registration, and config loader.
- [x] 03-02: Workspace sandbox manager, sensitive file exclusion, and source immutability verification.
- [x] 03-03: Disposable Android Gradle test fixture and end-to-end integration test harness.

---

### Phase 4: Android Protection Pipeline & Verification Engine
**Goal**: Deliver a functional, reproducible Android hardening pipeline for Android Gradle projects with automated objective verification.  
**Depends on**: Phase 3  
**Requirements**: AND-01, AND-02, AND-03, VER-01, VER-02, VER-03  
**Success Criteria**:
  1. `appshield doctor` verifies presence of Android build prerequisites (`java`, `javac`, `gradlew`, Android SDK build-tools, platform-tools).
  2. `appshield protect --platform android` successfully processes an Android Gradle project via isolated staging, injecting R8 rules, invoking AGP build, and saving the protected APK to `dist/protected/`. Standalone precompiled APKs treated as unsupported.
  3. Output overwrite guard prevents accidental destruction of existing destination artifacts.
  4. Signing workflow supports environment-variable-masked keystores without leaking credentials in logs or process tables; test-only signing used for fixture verification; production signing requires explicit confirmation.
  5. `appshield verify` executes objective empirical checks (build success, APK validity, renaming ratio, string scan, signature validity, zip alignment) and outputs `audit_report.json` with precise evidentiary classifications (no composite score).  
**Plans**: 4 plans (04-01: Adapter & R8 staging, 04-02: Safe build execution & signing, 04-03: Verification engine & string scanner, 04-04: CLI wiring & end-to-end matrix)

Plans:
- [x] 04-01: Android Gradle pipeline adapter, toolchain discovery, and R8 rule staging.
- [x] 04-02: Safe Gradle build execution, APK output extraction, and test signing.
- [x] 04-03: Empirical verification engine, string pool scanner, and mapping auditor.
- [x] 04-04: End-to-End CLI integration, automated test matrix, and security validation.
- [x] 04-A: Phase A Critical Product Blocker Remediation — removed fixture symbol assumptions, generalized `CHK-SYM-01` and manifest entry-point extraction, enforced `VerificationConfig` and pre-build `-dontobfuscate`/APK-task/signing safety checks, isolated `signing.py` subprocess environments via `build_safe_env()`, removed misleading doctor `"Live Builds Validated : 0"` message while surfacing read-only offline Gradle cache status, and added clean CLI exception handling plus the `unrelated_android_gradle_project` Kotlin DSL regression fixture.
- [x] 04-B1 & Part 1: System B String & Constant Vault — remediated B1 audit findings (non-vacuous `CHK-VLT-01`, `all_app_classes` validation conflict guard, Version Catalog / `projectDir` / dependency-graph reachability, literal `@`/top-level Kotlin/triple-quote extraction), and implemented offline AES-256-GCM (`VaultRuntimeTemplate` `--release 8`), OW2 ASM 9.2 pre-R8 transformer, AGP 8.2+ `ScopedArtifacts` init-script orchestration (`appshield/vault_engine.py`), and `CHK-VLT-01` Dalvik opcode/MUTF-8/R8-mapping DEX verification (`appshield/dex.py`, `appshield/verify.py`, `appshield/adapters/android.py`).
- [x] 04-B2 (Part 2 + Closure Audit): Real Android Integration, Multi-Module, Semantics & Tamper Proof — validated offline Gradle 8.2 / AGP 8.2.2 / R8 8.2.47 builds (`sample_android_gradle_project` Groovy/Java, `unrelated_android_gradle_project` Kotlin DSL `:mobile`/Java, and multi-module `:app`+`:core_lib`+`:shared_jvm`+`vendor_stub.jar`); hardened `is_verified_protected` / `is_vault_protected` / `protection_tier` semantics and made `CHK-VLT-01` mandatory when `data_protection.enabled: true`; enforced `exclude_modules` ownership over package-prefix overlap (`class_to_module`, `excluded_module_dirs`, longest-prefix `package_to_module`) with ledger module tracking (`included_modules`, `excluded_modules`, `transformed_modules`, `skipped_modules`, `uncovered_modules`); proved Conscrypt `AEADBadTagException` causal chain on live Android 37 ART (`dex[4696]` & `dex[5120]` -> `IllegalStateException(null, AEADBadTagException)` -> `ExceptionInInitializerError` vs structural bounds guard at `dex[4703]`); clarified Kotlin DSL vs uncached `kotlin-gradle-plugin` (`.kt` Gradle compile untested offline). Physical ARM64 device runtime, `.kt` Gradle compile, numeric constants, and encrypted `assets/` remain outside verified scope.
- [x] 04-C0: System C0 Native Protection Architecture & Feasibility Audit *(Design Only — C1–C6 Not Implemented)* — audited offline environment (JDK 17.0.21+9, Gradle 8.2, AGP 8.2.2, SDK 34/36/36.1, Build-Tools 34.0.0/36.0.0, `Pixel_7` x86_64 API 37 AVD present; Android NDK, CMake, Ninja, Clang, LLVM tools, and ARM64 device/sysimg absent), documented native threat model, C1–C6 design, ABI/16 KB page-alignment strategy, JNI/R8 boundary contract, and test-laboratory specification (`CONDITIONALLY READY FOR C1`).
- [x] 04-C1: System C1 Offline Native Discovery, Toolchain Diagnostics & ELF Foundations — implemented `NativeProtectionConfig`, `native_toolchain.py` + `doctor.py` native checks, `native_discovery.py`, defensive `elf.py`, and synthetic test laboratory.
- [x] 04-C2: System C2 Real Native Build & Runtime Verification — provisioned NDK r30 (`30.0.16248370`) + CMake `3.22.1` + Ninja `1.10.2`, built `tests/fixtures/native_jni_sample/` offline with AGP `8.2.2` / Gradle `8.2`, cross-verified `arm64-v8a` & `x86_64` ELFs against `llvm-readelf`/`llvm-nm`, verified `Pixel_7` `x86_64` API 37 JNI runtime, and added deterministic `find_library`/`set` CMake resolution.
- [x] 04-C3: System C3 Native Symbol Visibility & Export Control — implemented `appshield/native_protection.py` (staged `-fvisibility=hidden`, `-fvisibility-inlines-hidden`, `-ffile-prefix-map`, `-Wl,--exclude-libs,ALL`, `--version-script` via `finalizeDsl` + `CMAKE_PROJECT_INCLUDE`), `--native-symbols-out` private retention, `CHK-NAT-01`, Baseline vs Protected dual-ABI verification (`_Z26c3_internal_scoring_helperi` hidden while `JNI_OnLoad` & `nativePing` preserved), and `Pixel_7` `x86_64` runtime (`NATIVE_JNI_OK:49`). Physical ARM64 runtime and 16 KB full compliance remain unverified.
- [x] 04-C4: System C4 JNI Protection & Compatibility — implemented `appshield/jni_protection.py`, `dex.py` `proto_ids` descriptor extraction, targeted `appshield_jni_keep.pro` R8 rules via `finalizeDsl`, and `CHK-JNI-01`; verified static, dynamic `RegisterNatives`, overloaded, and escaped JNI bindings across `arm64-v8a` + `x86_64` and live `Pixel_7` `x86_64` API 37 runtime (`NATIVE_JNI_OK:49 mix=27 tag=C4:5 echo=ECHO:OK`). Physical ARM64 runtime and arbitrary computed C++ JNI patterns remain outside verified scope.
- [x] 04-C5: System C5 16 KB Page-Size Compliance *(Static & Packaging Verified; Runtime NOT VERIFIED)* — implemented `appshield/native_page_size.py`, `zipalign -P 16` in `signing.py`, linker `-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384`, and `CHK-NAT-16K`; verified `arm64-v8a` + `x86_64` `PT_LOAD`, `PT_GNU_RELRO` (`0x14000` vs `llvm-readelf -l`), and APK ZIP 16 KB alignment (`0x4000`, `0x14000`). 16 KB runtime remains `NOT VERIFIED` (`ps16k` system image absent).
- [x] 04-C6: System C6 Native Runtime Integrity Foundation — implemented `appshield/native_integrity.py` (`appshield_native_integrity.json` `schema_version="1.0"`, strict parser, `apksigner --print-certs` SHA-256 pinning, non-destructive `NativeIntegrityVerifier.java` + `dl_iterate_phdr`) and `CHK-NAT-INT`; verified real APK tamper attacks (mutated/injected/missing `.so`, wrong cert -> `FAIL`) and `Pixel_7` `x86_64` API 37 runtime. Physical ARM64 runtime and System D–F remain pending.
- [x] 04-D: System D Android Runtime Defense & Integrity Monitoring — implemented `appshield/runtime_defense.py`, `RuntimeDefenseConfig` (`monitor`/`enforce`), `extract_keystore_cert_sha256` (`appshield/signing.py`), per-build `HMAC-SHA256` `appshield_runtime_manifest.json` with XOR-split shares, `libappshield_rtd.so`, `AppShieldRuntimeDefense.java`, `AppShieldRuntimeInitProvider.java` (`RTD-SIG-01`, `RTD-NAT-01`, `RTD-DBG-01`, `RTD-INS-01`), and `CHK-RTD-01`; verified offline dual-ABI build and live `Pixel_7` `x86_64` API 37 normal startup (`VERIFIED`, `322 ms`) + re-signed tamper (`RTD-SIG-01` -> `TAMPER_DETECTED`, `38 ms`). Live Frida hooking and physical ARM64 runtime remain NOT VERIFIED.
- [x] 04-E: System E Android Anti-Repackaging, Asymmetric Licensing & Application Authenticity — implemented `appshield/licensing.py`, `LicensingConfig` & `ServerAuthorizationConfig`, offline ECDSA P-256 (`SHA256withECDSA`) keygen/signing/verification (`appshield license`), strict duplicate-key-rejecting parsers, `AppShieldLicenseVerifier.java` (`RTD-LIC-01`, `APPSHIELD_LIC`), and `CHK-LIC-01` / `CHK-AUTH-01`; verified offline dual-ABI build (`13 Passed / 0 Failed / 1 Informational`) and 5 live `Pixel_7` `x86_64` API 37 adversarial runs (`VALID`, `INVALID_SIGNATURE`, `EXPIRED`, `MISSING`, `CERT_MISMATCH`). Play Integrity, server-unavailable runtime, physical ARM64, and 16 KB runtime remain NOT VERIFIED.
- [x] 04-F: System F Independent Android Adversarial Security & Bypass Testing — implemented `appshield/attack_lab.py` and `docs/SYSTEM_F_INDEPENDENT_SECURITY_AUDIT.md`; evaluated `18` scenarios (`6 ATTACK_BLOCKED`, `7 ATTACK_DETECTED`, `2 ATTACK_SUCCESSFUL` proving `FND-SYS-E-01` `HIGH` client-only public-key replacement bypass, `3 UNSUPPORTED` for absent `frida`/`jadx`/`ps16k`, `0 TEST_ERROR`) -> Verdict: `SECURITY VALIDATION PASSED WITH CONDITIONS`.
- [x] 04-G: System G Security Remediation, Final Audit & Production Release Readiness — remediated `FND-SYS-C6-01` (`RTD-NAT-01` `ZipFile` `lib/<abi>/*.so` check verified live on `Pixel_7`), retained `FND-SYS-E-01` (`HIGH`) honestly with external server-trust spec (`NOT IMPLEMENTED`), verified G4 clean Windows venv offline wheel install (`appshield==0.1.0`), verified G5 multi-module `:app`+`:core_lib` compatibility + `Pixel_7` runtime, and produced `docs/FINAL_PRODUCTION_READINESS_AUDIT.md` -> Verdict: `READY WITH DOCUMENTED LIMITATIONS`.

---

### Phase 5: iOS Protection Engine & Mach-O Sanitization
**Goal**: Implement macOS/Xcode toolchain integration for iOS applications (Swift/Objective-C symbol stripping and binary hardening).  
**Depends on**: Phase 4  
**Requirements**: IOS-01, IOS-02  
**Success Criteria**:
  1. Platform adapter detects macOS host and Xcode command-line tools (`strip`, `dsymutil`, `otool`, `codesign`).
  2. Swift/Obj-C binary undergoes symbol stripping and metadata sanitization without corrupting dynamic linking or Mach-O load commands.
  3. Re-codesigning completes successfully and validates with `codesign --verify --deep`.  
**Plans**: 1 plan (05-01: iOS pipeline adapter and Mach-O verification)

Plans:
- [ ] 05-01: iOS toolchain integration, symbol stripping, and codesign validator.

---

### Phase 6: Windows Support (.NET & Native PE)
**Goal**: Implement Windows executable protection orchestration and AV heuristic risk evaluation.  
**Depends on**: Phase 4  
**Requirements**: WIN-01, WIN-02  
**Success Criteria**:
  1. Support for Windows .NET assemblies using established tools (such as Obfuscar) to rename symbols and encrypt string constants.
  2. Native PE header and symbol sanitization for compiled C/C++ binaries.
  3. AV safety check flagging high-risk heuristic patterns (e.g., suspicious PE section entropy or known packer signatures).  
**Plans**: 1 plan (06-01: Windows .NET/PE protection adapter and AV heuristic check)

Plans:
- [ ] 06-01: Windows pipeline adapter, .NET/PE protection orchestration, and AV risk analyzer.

---

### Phase 7: Portfolio Polish, Documentation & GitHub Release
**Goal**: Package AppShield into a world-class, production-ready open-source portfolio project with documentation, demo fixtures, and CI automation.  
**Depends on**: Phases 1–6  
**Requirements**: DOC-01, DOC-02  
**Success Criteria**:
  1. Professional README with architecture diagrams, quickstart guide, security disclosure policy, and sample audit reports.
  2. Automated test matrix running on GitHub Actions across Ubuntu, macOS, and Windows runners.
  3. Standalone packaging via PyInstaller / uv wheel release.  
**Plans**: 1 plan (07-01: Portfolio release, documentation, demo fixtures, and CI/CD)

Plans:
- [ ] 07-01: Portfolio release engineering, demo test apps, and documentation suite.

---

## Progress

**Execution Order:**
Phases execute in order: 1 → 2 → 3 → 4 → 5 → 6 → 7

| Phase | Plans Complete | Status | Completed |
|-------|----------------|--------|-----------|
| 1. Domain Research & Feasibility | 1/1 | Complete | 2026-10-24 |
| 2. Specs & Threat Model | 1/1 | Complete (Planning) | 2026-10-24 |
| 3. CLI Foundation & Sandboxing | 3/3 | Complete | 2026-10-27 |
| 4. Android Pipeline & Verification | 4/4 | Complete | 2026-11-10 |
| 5. iOS Protection Engine | 0/1 | Not started | - |
| 6. Windows Support | 0/1 | Not started | - |
| 7. Portfolio Release | 0/1 | Not started | - |

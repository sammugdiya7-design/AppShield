# AppShield v0.3.0 — Requirements Traceability Matrix

This matrix records the verified status of AppShield PRD and `v0.3.0` requirements. Interfaces, mocks, and documentation-only designs are explicitly distinguished from end-to-end validated implementations.

| ID | Requirement | Status (`v0.3.0`) | Evidence / Notes |
|---|---|---|---|
| **FR-001..020** | Core Android Orchestration, R8, Signing, Verification, Immutability | **Implemented & Verified** | APK & AAB builds + Linux KVM API 34 runtime CI (`tests/` + `.github/workflows/android-runtime.yml`). |
| **FR-021** | Protection Profiles (`standard`, `enhanced`, `maximum`) | **Implemented & Verified** | Tested in `tests/test_part3_profiles_assets_evidence.py` and CLI `--profile`. |
| **FR-022** | String Vault (`AES-256-GCM`), Asset Vault, Numeric Constants & Hardware Keystore | **Partial** | String Vault + Asset Vault implemented and runtime-verified; **numeric constant obfuscation** and **hardware-backed TEE/StrongBox/KMS key management** remain **NOT IMPLEMENTED**. |
| **FR-023** | Encrypted Asset Vault (`AppShieldAssetVault.openAsset`) | **Implemented & Verified** | Tested in `tests/test_part3_profiles_assets_evidence.py` and combined A–E AAB runtime. |
| **FR-024** | Native C/C++ Protection, JNI, 16 KB ELF/ZIP Static, Physical ARM64 & 16 KB Runtime | **Partial** | C1–C6 static/build/API 34 `x86_64` JNI runtime verified; **physical ARM64 hardware** and **genuine 16 KB (`ps16k`) kernel runtime** remain **NOT VERIFIED / DEFERRED**. |
| **FR-025** | Runtime Defense (`AppShieldRuntimeDefense`) | **Implemented (Client-Side)** | Non-destructive checks implemented; subject to `FND-SYS-D-01` DEX share recoverability. |
| **FR-026** | Independent Adversarial Testing & Independent Runtime Validation | **Partial** | Local `attack_lab.py` + automated API 34 CI runtime implemented; **independent third-party developer/device validation** remains **DEFERRED**. |
| **FR-028** | Trusted Authorization & Google Play Integrity | **Partial** | `ServerAuthorizationService`, `ReferenceAuthorizationServer` (`/v1/health`, `/v1/ready`, rate/size limits, outage policy), and `GooglePlayIntegrityClient` + `PlayIntegrityPolicy` implemented and integration-tested locally; **hosted production deployment** and **live Google Play Integrity API verification** (`is_live_google_verified=True`) remain **BLOCKED ON EXTERNAL CREDENTIALS / PLAY CONSOLE**. |
| **FR-030** | iOS Protection Support | **NOT IMPLEMENTED** | Deferred (explicitly rejected by platform checks). |
| **FR-031** | Windows Application Protection Support | **NOT IMPLEMENTED** | Deferred (explicitly rejected by platform checks). |
| **COMPAT-FW** | Flutter, React Native & Dynamic-Feature String Vault | **Partial / Deferred** | Library modules, product flavors, and Jetpack Compose AAB builds verified; Flutter/React Native end-to-end protection and dynamic-feature String Vault remain **DEFERRED**. |
| **SYS-O..S** | v0.2.1 Key Permissions, Evidence Authenticity, Config/Archive Safety, Clean Packaging | **Implemented & Verified** | Verified in `tests/test_v021_remediation.py`, clean runtime-only wheel installs, and CI. |
| **SYS-T..Y** | v0.3.0 Auth Architecture, Play Integrity Interface, Key Lifecycle, Licensing, Decomposition, Integration CI | **Implemented & Tested Locally** | Verified in `tests/test_v030_production_readiness.py`; remote CI validation pending push. |

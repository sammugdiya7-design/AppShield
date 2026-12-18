# AppShield Architectural Improvement Plan (Post-v0.2.1)

This plan documents incremental, non-breaking decomposition opportunities for the largest modules in AppShield, targeted for `v0.3.0` and `v1.0.0`. No large rewrite was performed in `v0.2.1` to preserve existing stability and test contracts.

## Module Decomposition Targets

| Module | Current Size (approx. stmts) | Primary Responsibilities Mixed Today | Proposed Incremental Split |
|---|---|---|---|
| `appshield/verify.py` | 1,139 | Policy evaluation, APK/AAB/DEX/ELF/JNI/16K/RTD/LIC checks, report dataclasses, terminal/Markdown/JSON formatters | Split into `verify_policy.py`, `verify_formatters.py`, and per-system check modules (`checks_android.py`, `checks_native.py`, `checks_runtime.py`) while keeping `VerificationEngine` as a thin facade. |
| `appshield/data_protection.py` | 827 | Configuration analysis, ASM Java/Kotlin class generation, Vault runtime staging, and ledger serialization | Separate `vault_codegen.py` (Java/ASM template generation) from `data_protection.py` (analysis and ledger orchestration). |
| `appshield/adapters/android.py` | 670 | Project inspection, staging orchestration, R8/Vault/Native/RTD/Licensing wiring, signing, verification, and export | Extract `android_staging.py` (Gradle/plugin injection) and `android_export.py` (signing, bundletool, evidence export) behind `AndroidPipelineAdapter`. |
| `appshield/config.py` | 664 | Dataclasses, profile presets, schema validation for Systems A–E, and YAML/JSON loading | Extract per-subsystem schema validators (`config_android.py`, `config_native.py`, `config_licensing.py`) and centralize strict primitive parsers (`_require_bool`, `_require_int`, `_require_str`). |
| `appshield/signing.py` | 404 | Keystore resolution, `apksigner` APK signing/verification, `jarsigner` AAB signing/verification, and `keytool` cert extraction | Split APK signing (`signing_apk.py`) and AAB/jarsigner (`signing_aab.py`) behind a shared `signing.py` interface. |
| `appshield/licensing.py` | 398 | Keypair generation, OpenJDK crypto helper compilation, license claim validation, Java runtime verifier staging, and `CHK-LIC-01`/`CHK-AUTH-01` | Separate `crypto_keys.py` (ECDSA keypair/permission management) and `license_verifier_codegen.py` from `licensing.py`. |

## Execution Principles

1. Preserve all public imports in `appshield/__init__.py` and existing module facades during migration.
2. Require all five quality gates (`ruff`, `ruff format`, `mypy`, `bandit`, `pytest --cov=appshield`) and real Android fixture builds to pass after each module split.
3. Introduce no new third-party runtime dependencies.
